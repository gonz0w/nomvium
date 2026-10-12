# Fixed native startup failure qualification

Scope: [#127](https://github.com/gonz0w/nomvium/issues/127), under
[#55](https://github.com/gonz0w/nomvium/issues/55). Requirements CONTROL-01–CONTROL-03 /
PROBE-07–PROBE-08 / M1-09; FAIL-01–FAIL-04 follow the merged
[failure Test Design](../milestones/M1/NATIVE-CONTROL-FAILURE-TDD.md).
The [merged caller/admission implementation](native-failure-integration.md) supplies
fixed fixture mechanics; its portable checks do not qualify native failures.

## Frozen sequence and admission

Freeze clean signed/DCO source and pass make verify, lifecycle/analyzer regressions,
race and bounded decoder/routing fuzz before execution. Each run owns a fresh
restricted OpenBSD 7.9 AMD64 snapshot guest with 2 TCG CPUs and 2 GiB memory,
revoked bootstrap access and reviewed signed patches 001–034. Independently complete
installed-key source authentication/tamper rejection, both fresh matched five-binary
builds and eleven stock protocol/sixteen stock security cases.

Run the fixed `--startup-interruption` profile first and separately admit its
immutable failed originals using `startup-failure-report.py`. Run
`--startup-raw-guard` in a second fresh guest and separately admit its actual sampled
rejection. Each has eight unchanged baseline arms and exactly one selected traced
failure arm. Preserve actual signal/cause/size/checkpoint/FD routing and full bounded
helper/raw/decoder/stderr exports, with source/tool/image and owned process/group/path
postconditions. Original driver/native/outer failures remain failed; unrelated errors,
missing exports or unknown cleanup remain unqualified.

Only after both failures are separately admitted, execute `--traced-startup` on a
third fresh guest using the same signed implementation and unchanged execution inputs.
Require all ten normal arms and both complete authenticated traces through orderly
zero exit. Retain strict normal summary/envelope acceptance and independently observe
all three VM PID/group absences. Documentation-only evidence descendants preserve
every executed input and never rebind original candidates.

## Evidence boundaries

This document records the authorized experiment and its candidate-specific results.
Receipts below identify source/tree/base/actual PR title, each UUID/profile,
original run/report/log hashes, runtime, prerequisites, separate analyses and cleanup.
Retain every failed/skipped attempt individually. A failed native precondition cannot
be relabeled as the intended injection or repaired by a normal repeat. Corrections
must preserve reviewed bounds, original evidence and affected fresh-run sequence.

Complete post-start FD/resource limits remain a separate #55 slice. These sampled
file guards and inherited limits are not a complete reduced-daemon resource profile.
Packet/emission/capability #56/#57, budgets #53, historical EOF/25/460 SERVFAIL,
production confinement, backend adoption, concurrent recovery, pressure/load/soak,
M1 #22 and explicit personal-use acceptance remain open. No new resolver patch,
performance claim, runtime dependency, new workflow, service installation or live
network change is authorized by this component.

## Frozen candidate and preflight receipt

Executed clean signed/DCO source `cce7007df41079c5e0f2e1c72a7d7e48d229ab4b`, tree `e8c8dc256f5ceeff7848c9f40bc74f22afe3b143`, resolved base `1b453da4275956232e2150e3eb0e9880d663bc35`; actual PR title `docs(dns): record native startup failure qualification evidence`. The executed change contains only the pickup documentation; every tool input matches the merged caller/admission implementation.

Preflight ran `2026-10-12T15:06:52.079069+00:00` through `2026-10-12T15:09:24.843391+00:00` UTC on Darwin 27.0.0 arm64 with pinned Go 1.27.1 / Python 3.14.7. `make verify` passed 305 Python tests, Go/vet, ShellCheck, content/link/license/configuration/secret checks and OpenBSD AMD64 cross-builds. Focused lifecycle/failure regressions and race checks passed.

Thirty-second/two-worker, 65,536-byte fuzz bounds: partial decoder **1,379,038 executions**; thread/FD routing **516,508 executions**. Contributor SSH signature and matching author DCO were independently verified. Portable checks and cross-builds do not supply native acceptance.

| Preflight check | Retained log SHA-256 |
|---|---|
| signature | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| dco | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| verify | `b7e67391dd3c187baa37c1e102dcd7eab9cf65402b2b3a994066c70ecd1fe39e` |
| lifecycle | `e66381dd2d9d8e7e63991d14d4c0b9adbcfaa36ee3e2a97fb9823d5d2509acf5` |
| race | `7a7d551c070a717b6af96baa136f114627c6b1301870fe8e0db932d47c8ce483` |
| decoder-fuzz | `2a4cdb6a13e1eae5f271eedb44ab3541e230f98cf69e196380a7cb397e28fba2` |
| routing-fuzz | `8cace4d8547a6eb86274baff6eb448c381eed1b0a35465fb52e0cc224b17004c` |

## Original native attempts and separate admission


### startup-interruption: `a1dccb7c-fc19-4774-a5aa-b8b5d3aa9194`

Fresh native run `2026-10-12T15:09:40.191210+00:00` through `2026-10-12T15:51:50.018799+00:00` UTC. Original outer exit **1**, `passed=false`; separate admission **true**. Original error: `native startup failure fixture returned 1`. Independent analysis error: `none`. Originals remain unchanged.

Guest: OpenBSD 7.9 AMD64, 2 TCG CPUs / 2 GiB, restricted user networking and loopback fixture SSH only. Bootstrap revoked: `True`. Protocol cases: **11**; security cases: **16**. Source unchanged: `True`; base image unchanged: `True`.

Image SHA-256 `84bd3eb636fdcfbb10f710ffd9b65cd056f31bc0b3560cd9ae4630074f86b062`; QEMU SHA-256 `25afcb2986e4a0f2c567de17273f55de3c99792b78a07c99e923bb62024c088f`; QEMU version `QEMU emulator version 11.1.1`. Reviewed patch/reboot receipt: signature `True`, installed `34`, pending `0`, new boot `True`.

Original complete outer stdout/stderr: 16844 bytes / SHA-256 `6ba9e8b6db9305bdd54470033015eb50b45385e501091cf9cce5968e497e8aa9`.

Separate admission stdout/stderr: 1950 bytes / SHA-256 `0bc71f1588e06270f9cc423ec4935ce1064d67309ae5a670325eae419d4302d9`.

Repeating independent admission produced the identical separate receipt while original report/log/analysis hashes stayed unchanged.

Original ordered native result/postcondition markers (successful prerequisites do not turn a failure report into a normal pass):

```text
RESULT	unbound-source-authenticated	PASS
RESULT	unbound-source-reconstructed	PASS
RESULT	unbound-private-build	PASS
RESULT	diagnostic-native-build	PASS
FAILUREDRIVER	owned-interruption	1
FAILUREPOSTCONDITIONS	owned-interruption	CHECKED
STARTUPROOT	/var/dns-lab-startup.op7Wxpei	ABSENT
BUILDPATHS	ABSENT
RESULT	unbound-source-cleanup	PASS
RESULT	unbound-build-cleanup	PASS
RESULT	diagnostic-build-cleanup	PASS
RESULT	startup-failure-cleanup	PASS
```

Original driver: **9 attempted arms / 1 traces**, owned daemon path absent `True`, inherited parent FD soft/hard `6144/6144`; error `fixed owned child SIGKILL interruption
fixed owned child SIGKILL interruption
fixed owned child SIGKILL interruption`.

| Arm | Actual exit / signal | Started / reaped / group absent | Original error |
|---|---|---|---|
| stock | 0 / 0 | True / True / True | `none` |
| unchanged | 0 / 0 | True / True / True | `none` |
| default | 0 / 0 | True / True / True | `none` |
| off | 0 / 0 | True / True / True | `none` |
| on | 0 / 0 | True / True / True | `none` |
| empty | 1 / 0 | False / True / True | `none` |
| case | 1 / 0 | False / True / True | `none` |
| invalid | 1 / 0 | False / True / True | `none` |
| traced-off | -1 / 9 | True / True / True | `fixed owned child SIGKILL interruption\nfixed owned child SIGKILL interruption\nfixed owned child SIGKILL interruption` |

Actual failure profile `owned-interruption`, PID/TID `37969/446183`; completed attachment `True`; trigger `True` / cause `fixed owned child SIGKILL interruption`. Requested signal `9`, sent `True`; threshold `0`, first sampled raw bytes `0`, retained native size `64`. Raw/stderr capture complete `True/True`; decoder attempted/complete `True/True`.

Trace mode `1`, PID/TID `37969/446183`, sampled polls `3`, cleared `True`, passed `False`; original error `fixed owned child SIGKILL interruption
fixed owned child SIGKILL interruption`. Raw SHA-256 `c6e4b0c4720317a773d8e51723e2e201351f70e6408176c9a6729795d46904f6`; decoder `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`; stderr `b96b77a1bc2ba41c95245310ca87064c450e61464c52a958944b5e0e93fa8411`.

| Native checkpoint | Exact profile / thread | Child FD-2 device / inode / mode / access / size | Parent held FD / access / size |
|---|---|---|---|
| Before | `37969 55580 37969 53 53 53 53 53 53 53 12 0 1971564 S` / `37969 55580 446183` | `4,4 / 1555211 / 100600 / w / 196` | `3 / we / 196` |
| Attached | `37969 55580 37969 53 53 53 53 53 53 53 12 80000216 1971564 S` / `37969 55580 446183` | `4,4 / 1555211 / 100600 / w / 196` | `3 / we / 196` |
| Trigger | `37969 55580 37969 53 53 53 53 53 53 53 12 80000216 1971564 S` / `37969 55580 446183` | `4,4 / 1555211 / 100600 / w / 196` | `3 / we / 196` |

Direct-launch empty pledge/chroot observations and inherited FD bounds do not establish a complete post-start resource or production confinement profile.

| Owned helper PID / fixed argv | Actual exit / reaped / group absent | Complete stdout bytes / SHA-256 | Complete stderr bytes / SHA-256 |
|---|---|---|---|
| 3278 / `/usr/bin/ktrace -a -t cui -f /var/dns-lab-startup.op7Wxpei/trace-off/native.ktrace -p 37969` | 0 / True / True | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| 14286 / `/usr/bin/ktrace -c -f /var/dns-lab-startup.op7Wxpei/trace-off/native.ktrace` | 0 / True / True | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| 39900 / `/usr/bin/kdump -H -T -n -d -x -m 128 -t cui -f /var/dns-lab-startup.op7Wxpei/trace-off/native.ktrace` | 0 / True / True | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
Separate strict admission: `failure_postconditions_admitted=True`, `normal_controls_passed=False`; matched compilation `True`. Retained raw/decoder bytes `64/0`, complete partial-decoder replay `{"Empty": true, "Headers": 0, "Mode": 1, "PID": 37969, "TID": 446183}`.

VM PID `54554`: actual return `0`, escalation `False`, verified teardown `True`; independently observed PID/group absence `True`; cleanup error `none`.

| Immutable original artifact | Bytes | SHA-256 |
|---|---:|---|
| report.json | 16225 | `7a3fafb4b4d072e1a82520332ea73fbfc2652c7fd75034bf58650f346f95cb93` |
| teardown.json | 79 | `48eb0ff0293ed025844ab7791aac672fc3bcdfb03465b6f47582ebe2234843c1` |
| teardown.started.json | 15 | `8f51eff5087b772fb9113d6aba3e6458abfbe987d5970e6cf4d25122cc8426ad` |
| native.log | 2401 | `e42e677558eb44ba2de8cc701aad97fcc64230ae90f886d6a3f1bdf9f9d08c3d` |
| security.log | 9590 | `57d9bcc94932d90fe2a2311248d87fc4fa78721b6c86345e6618f0d2f240c9bd` |
| patch.log | 2841 | `25a886097a8498241452b3ddd827bbc20b70af755cca0b9ee8b67c5fb2a187dd` |
| startup-interruption.log | 3930288 | `23bb9f4ad6cc91f1bf818de9f7aaa6c42d8dfc4b6647150ab98828463c8d5e44` |
| unbound-build | 5811655 | `5481eeffa64bc8fe01b14c68aa9288ca0aef43bb163664f020deca587f02ec46` |
| unbound-source | 5020124 | `fc0cd0d5758de75c38a62cfbf0a6d283afadf5e6b1118bad136ebcff91d92b2d` |
| unbound-source-input.tar | 217640960 | `cece50ad38ba7860d9a903e9220d8cbb1f8c2255f85c9a31019fdae932250f43` |
| startup-failure-analysis.json | 1950 | `0bc71f1588e06270f9cc423ec4935ce1064d67309ae5a670325eae419d4302d9` |
| startup-interruption-evidence/Makefile | 138355 | `df2847bcc85e3dfe9774fd98cb319a76af4859ab7b3868fcd83db21e9836c39b` |
| startup-interruption-evidence/authenticate.log | 79 | `cf723306c3900340d82bbcef61f6169d0abf28b09745d9c35c656af51488240d` |
| startup-interruption-evidence/build-artifacts.tsv | 435 | `77c920f58ba2c67b0d5c9620f674d4bc7571fa2aca10423b85f1d9e4efe5b296` |
| startup-interruption-evidence/build-driver.log | 207 | `97ac41e7ad4e2bd83e898b9ceca77afe6ada8eec3af6dc24766d2e016fb36020` |
| startup-interruption-evidence/build-flags.log | 459 | `226a5edabfefe1a95181333b535aafe0f2b826d942862f2572fef8b759a6e26e` |
| startup-interruption-evidence/build-inputs.json | 654730 | `368b62809ae94afb10ac8d6d80dca2f180a6fdf1110fa3669791bc151ad867eb` |
| startup-interruption-evidence/build-libraries.tsv | 956 | `e3a2923a710134772cb54fb4a58908bdac67542cfce233af451734bb73c26621` |
| startup-interruption-evidence/build-profile.tsv | 1785 | `3754fe94e00b7ef8851839f5bfc0f1b0ee19a8e32be410f6b645fd6e2333fa23` |
| startup-interruption-evidence/build.log | 69066 | `2d46cb362d869f3cb05264525f4656a66846ebd7a83d85a5981e0f8073328878` |
| startup-interruption-evidence/compiler.log | 105 | `3e1b0c72b1bd6d38130819611daa2586dd64b74789b4e3216d05344515e137f7` |
| startup-interruption-evidence/config.h | 49826 | `3655e2cf38b6c679703b42c47f9d32283df927b9dccbdfecfbff74acdea77dad` |
| startup-interruption-evidence/config.log | 365288 | `d58d29153df410a19fea9e2b9a3061a919b4decb5accc93c3c50c3e752e9f2b2` |
| startup-interruption-evidence/config.status | 64240 | `452a4d0a79615b2c11cc0816d7336d1bd0b04e50805da87b130db011565350a2` |
| startup-interruption-evidence/diagnostic-Makefile | 138327 | `f684d8c51322bb3b980ce976198d9a90a2674b441a49285b01c8c26b43e7c1ad` |
| startup-interruption-evidence/diagnostic-build-artifacts.tsv | 435 | `af23ca36b44698687cd1e289841c831285097ce78df54ca3caadd4c032357178` |
| startup-interruption-evidence/diagnostic-build-driver.log | 639 | `b853bd19735d932a51c66c9f87821adfd692910c2c5a1d3a7b75a09c3923cca4` |
| startup-interruption-evidence/diagnostic-build-flags.log | 456 | `32755466937fce1039b04727c4415849b06de03a66ee15c19f6264b7b090be98` |
| startup-interruption-evidence/diagnostic-build-inputs.json | 654730 | `368b62809ae94afb10ac8d6d80dca2f180a6fdf1110fa3669791bc151ad867eb` |
| startup-interruption-evidence/diagnostic-build-libraries.tsv | 956 | `e3a2923a710134772cb54fb4a58908bdac67542cfce233af451734bb73c26621` |
| startup-interruption-evidence/diagnostic-build-profile.tsv | 1818 | `d092d451e4f169698efbeade96a40c5f715a68c4b0a527ad788740d844b8b9df` |
| startup-interruption-evidence/diagnostic-build.log | 60957 | `9df1410fcd3c156b99400a68a205b40331652a8d3ea953fb689dbe9675214839` |
| startup-interruption-evidence/diagnostic-compiler.log | 105 | `3e1b0c72b1bd6d38130819611daa2586dd64b74789b4e3216d05344515e137f7` |
| startup-interruption-evidence/diagnostic-config.h | 49826 | `3655e2cf38b6c679703b42c47f9d32283df927b9dccbdfecfbff74acdea77dad` |
| startup-interruption-evidence/diagnostic-config.log | 361771 | `12549f2d3e2bd6b15267884d1aa150fef533e0ac010e5dec6fa24188ebd0b55e` |
| startup-interruption-evidence/diagnostic-config.status | 64181 | `67d0fa5791cf7ab214644beda3c3bbbf58df95a84d989f9ca2f2e3908a6d9533` |
| startup-interruption-evidence/diagnostic-control-after.tsv | 435 | `77c920f58ba2c67b0d5c9620f674d4bc7571fa2aca10423b85f1d9e4efe5b296` |
| startup-interruption-evidence/diagnostic-header-limits.log | 27325 | `6e9b52a414759ae7ec7cb06e2d47cce01b8d0f0d5b12b0a5fb87deb60efb53f7` |
| startup-interruption-evidence/diagnostic-libtool | 352070 | `51e5627a0e6b4ca4d83120169cc56b2e85759cf33ce776a542a943b17ac95159` |
| startup-interruption-evidence/diagnostic-linker.log | 41 | `0c2636b6e7917e995c4ca8dadf6741ab7ee6bc6615bd4f183ce232ba6f22ac77` |
| startup-interruption-evidence/diagnostic-patched-after.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| startup-interruption-evidence/diagnostic-rebuilt-ldd.log | 1941 | `8cc9eb55a9535ed0605956eedd3e1eb1a4e872558f03c4723637024c4dcb0439` |
| startup-interruption-evidence/diagnostic-rebuilt-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| startup-interruption-evidence/diagnostic-release-after.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| startup-interruption-evidence/diagnostic-stock-ldd.log | 1713 | `dd9558a11dbf6f51e40a2907d995c277386a9625840805cf2fa3fd3338a5ed6b` |
| startup-interruption-evidence/diagnostic-stock-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| startup-interruption-evidence/diagnostic-tools-after.tsv | 1482 | `fb1460915faf1f5a763e4a18086b0d231735c254196b78f425378cd96b4554a8` |
| startup-interruption-evidence/extract-patched.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| startup-interruption-evidence/failure-captured-stderr.log | 196 | `b96b77a1bc2ba41c95245310ca87064c450e61464c52a958944b5e0e93fa8411` |
| startup-interruption-evidence/guard.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| startup-interruption-evidence/libtool | 352070 | `51e5627a0e6b4ca4d83120169cc56b2e85759cf33ce776a542a943b17ac95159` |
| startup-interruption-evidence/linker.log | 41 | `0c2636b6e7917e995c4ca8dadf6741ab7ee6bc6615bd4f183ce232ba6f22ac77` |
| startup-interruption-evidence/patch-apply.log | 234692 | `a198cfbdef8be8a8499542512d9d403b8cf79b2721236114e77f61b439c0a081` |
| startup-interruption-evidence/patch-check.log | 234692 | `a198cfbdef8be8a8499542512d9d403b8cf79b2721236114e77f61b439c0a081` |
| startup-interruption-evidence/patched-after.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| startup-interruption-evidence/patched.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| startup-interruption-evidence/profile.tsv | 1066 | `3df466cf858f91b675442ddfa1f86f910fb511f2ceb05f8fa811d98ab5b1b13a` |
| startup-interruption-evidence/rebuilt-ldd.log | 1875 | `5eae5e37f322f31036d574a12ea1578f9d40bcfd4f88ca8b7beda5255d7b6f08` |
| startup-interruption-evidence/rebuilt-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| startup-interruption-evidence/release-after.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| startup-interruption-evidence/release.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| startup-interruption-evidence/startup-control-after.tsv | 435 | `77c920f58ba2c67b0d5c9620f674d4bc7571fa2aca10423b85f1d9e4efe5b296` |
| startup-interruption-evidence/startup-diagnostic-after.tsv | 435 | `af23ca36b44698687cd1e289841c831285097ce78df54ca3caadd4c032357178` |
| startup-interruption-evidence/startup-driver.json | 25523 | `c1c174478a293846b2f7b6e4a1f28f81373a2dd4179e24afd3bef93685e219e6` |
| startup-interruption-evidence/startup-patched-after.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| startup-interruption-evidence/startup-release-after.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| startup-interruption-evidence/startup-tools-after.tsv | 1968 | `80795ac9802c1c7a0484dde5154337a828d34c67db1a3358eb3a33344388e37d` |
| startup-interruption-evidence/startup-tools-before.tsv | 1968 | `80795ac9802c1c7a0484dde5154337a828d34c67db1a3358eb3a33344388e37d` |
| startup-interruption-evidence/stock-ldd.log | 1713 | `8a960a105f79e99ac9d5622ed8f4006f3e6cfdc376387de16d544329083c3654` |
| startup-interruption-evidence/stock-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| startup-interruption-evidence/tamper-manifest.log | 39 | `d7e45910795e5b65eb709a9853675b47e207a9b82b7cebd5c49b61be7d11656e` |
| startup-interruption-evidence/tamper-patch.log | 39 | `d7e45910795e5b65eb709a9853675b47e207a9b82b7cebd5c49b61be7d11656e` |
| startup-interruption-evidence/targets.log | 36 | `12e6f5c0a7a87ee809df4622cbb7ff494841f7321c875841ea0e4ca2a651a9f2` |
| startup-interruption-evidence/trace-0-helper-0-stderr.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| startup-interruption-evidence/trace-0-helper-0-stdout.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| startup-interruption-evidence/trace-0-helper-1-stderr.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| startup-interruption-evidence/trace-0-helper-1-stdout.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| startup-interruption-evidence/trace-0-helper-2-stderr.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| startup-interruption-evidence/trace-0-helper-2-stdout.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| startup-interruption-evidence/trace-0-kdump.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| startup-interruption-evidence/trace-0-native.ktrace | 64 | `c6e4b0c4720317a773d8e51723e2e201351f70e6408176c9a6729795d46904f6` |
| startup-interruption-evidence/trace-0-stderr.log | 196 | `b96b77a1bc2ba41c95245310ca87064c450e61464c52a958944b5e0e93fa8411` |

### startup-raw-guard: `56690dea-6149-4099-a8ef-392ae2801c08`

Fresh native run `2026-10-12T15:52:19.175376+00:00` through `2026-10-12T16:24:58.446204+00:00` UTC. Original outer exit **1**, `passed=false`; separate admission **true**. Original error: `native startup failure fixture returned 1`. Independent analysis error: `none`. Originals remain unchanged.

Guest: OpenBSD 7.9 AMD64, 2 TCG CPUs / 2 GiB, restricted user networking and loopback fixture SSH only. Bootstrap revoked: `True`. Protocol cases: **11**; security cases: **16**. Source unchanged: `True`; base image unchanged: `True`.

Image SHA-256 `84bd3eb636fdcfbb10f710ffd9b65cd056f31bc0b3560cd9ae4630074f86b062`; QEMU SHA-256 `25afcb2986e4a0f2c567de17273f55de3c99792b78a07c99e923bb62024c088f`; QEMU version `QEMU emulator version 11.1.1`. Reviewed patch/reboot receipt: signature `True`, installed `34`, pending `0`, new boot `True`.

Original complete outer stdout/stderr: 16840 bytes / SHA-256 `481b110428db29bc91d395fb09341788ffbde9cdd41d0f8ed43769bc878e799d`.

Separate admission stdout/stderr: 1950 bytes / SHA-256 `1e07fdb437731f85b648599f2306d9423cb1f5867c878dd6fb6975f46d2b568c`.

Repeating independent admission produced the identical separate receipt while original report/log/analysis hashes stayed unchanged.

Original ordered native result/postcondition markers (successful prerequisites do not turn a failure report into a normal pass):

```text
RESULT	unbound-source-authenticated	PASS
RESULT	unbound-source-reconstructed	PASS
RESULT	unbound-private-build	PASS
RESULT	diagnostic-native-build	PASS
FAILUREDRIVER	sampled-raw-guard	1
FAILUREPOSTCONDITIONS	sampled-raw-guard	CHECKED
STARTUPROOT	/var/dns-lab-startup.MWGPOCYt	ABSENT
BUILDPATHS	ABSENT
RESULT	unbound-source-cleanup	PASS
RESULT	unbound-build-cleanup	PASS
RESULT	diagnostic-build-cleanup	PASS
RESULT	startup-failure-cleanup	PASS
```

Original driver: **9 attempted arms / 1 traces**, owned daemon path absent `True`, inherited parent FD soft/hard `6144/6144`; error `fixed sampled raw byte rejection: size >= 64
fixed sampled raw byte rejection: size >= 64
fixed sampled raw byte rejection: size >= 64`.

| Arm | Actual exit / signal | Started / reaped / group absent | Original error |
|---|---|---|---|
| stock | 0 / 0 | True / True / True | `none` |
| unchanged | 0 / 0 | True / True / True | `none` |
| default | 0 / 0 | True / True / True | `none` |
| off | 0 / 0 | True / True / True | `none` |
| on | 0 / 0 | True / True / True | `none` |
| empty | 1 / 0 | False / True / True | `none` |
| case | 1 / 0 | False / True / True | `none` |
| invalid | 1 / 0 | False / True / True | `none` |
| traced-on | -1 / 9 | True / True / True | `fixed sampled raw byte rejection: size >= 64\nfixed sampled raw byte rejection: size >= 64\nfixed sampled raw byte rejection: size >= 64` |

Actual failure profile `sampled-raw-guard`, PID/TID `15550/333145`; completed attachment `True`; trigger `True` / cause `fixed sampled raw byte rejection: size >= 64`. Requested signal `0`, sent `False`; threshold `64`, first sampled raw bytes `64`, retained native size `64`. Raw/stderr capture complete `True/True`; decoder attempted/complete `True/True`.

Trace mode `2`, PID/TID `15550/333145`, sampled polls `3`, cleared `True`, passed `False`; original error `fixed sampled raw byte rejection: size >= 64
fixed sampled raw byte rejection: size >= 64`. Raw SHA-256 `28bb1972616686c7fcaefca015f4de9dc698e6d5ec57788b734e6db3c0546ff7`; decoder `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`; stderr `449eea84bad9b6fa4cc063b9ced58a821a396f41584e12859c729706464a4939`.

| Native checkpoint | Exact profile / thread | Child FD-2 device / inode / mode / access / size | Parent held FD / access / size |
|---|---|---|---|
| Before | `15550 4801 15550 53 53 53 53 53 53 53 12 0 1971568 S` / `15550 4801 333145` | `4,4 / 362891 / 100600 / w / 196` | `3 / we / 196` |
| Attached | `15550 4801 15550 53 53 53 53 53 53 53 12 80000216 1971568 S` / `15550 4801 333145` | `4,4 / 362891 / 100600 / w / 196` | `3 / we / 196` |
| Trigger | `15550 4801 15550 53 53 53 53 53 53 53 12 80000216 1971568 S` / `15550 4801 333145` | `4,4 / 362891 / 100600 / w / 196` | `3 / we / 196` |

Direct-launch empty pledge/chroot observations and inherited FD bounds do not establish a complete post-start resource or production confinement profile.

| Owned helper PID / fixed argv | Actual exit / reaped / group absent | Complete stdout bytes / SHA-256 | Complete stderr bytes / SHA-256 |
|---|---|---|---|
| 5412 / `/usr/bin/ktrace -a -t cui -f /var/dns-lab-startup.MWGPOCYt/trace-on/native.ktrace -p 15550` | 0 / True / True | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| 70611 / `/usr/bin/ktrace -c -f /var/dns-lab-startup.MWGPOCYt/trace-on/native.ktrace` | 0 / True / True | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| 4534 / `/usr/bin/kdump -H -T -n -d -x -m 128 -t cui -f /var/dns-lab-startup.MWGPOCYt/trace-on/native.ktrace` | 0 / True / True | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
Separate strict admission: `failure_postconditions_admitted=True`, `normal_controls_passed=False`; matched compilation `True`. Retained raw/decoder bytes `64/0`, complete partial-decoder replay `{"Empty": true, "Headers": 0, "Mode": 2, "PID": 15550, "TID": 333145}`.

VM PID `79346`: actual return `0`, escalation `False`, verified teardown `True`; independently observed PID/group absence `True`; cleanup error `none`.

| Immutable original artifact | Bytes | SHA-256 |
|---|---:|---|
| report.json | 16221 | `123d23983bcfc7dfb8e8845253ca9abdd47bb679b3365ae9c41eed6603f45c03` |
| teardown.json | 79 | `b071c162d0de16353f2c72bdf7adb2b03df7d023eab86dbce6e5a1f653124b8f` |
| teardown.started.json | 15 | `dc1c470e30a7daf895fa67a801478968fac7dbd51ba1ea898b6352925f8e54ec` |
| native.log | 2401 | `afe90f9473e4fff83f4f0ea4eb9633f5b558a84dee8dd9a01a6285cf0cf056eb` |
| security.log | 9592 | `3195fa9e74adba3a5983c7cdbb627378bc36dd81b325d267b2e6b481cbc98943` |
| patch.log | 2841 | `25a886097a8498241452b3ddd827bbc20b70af755cca0b9ee8b67c5fb2a187dd` |
| startup-raw-guard.log | 3930389 | `13364ea20d88e49a1e42ef740227929b48b636bf6b57763a8bedc02bc8236ce2` |
| unbound-build | 5811655 | `5481eeffa64bc8fe01b14c68aa9288ca0aef43bb163664f020deca587f02ec46` |
| unbound-source | 5020124 | `fc0cd0d5758de75c38a62cfbf0a6d283afadf5e6b1118bad136ebcff91d92b2d` |
| unbound-source-input.tar | 217640960 | `b2121f9cd3d3e1a27c443da532aa51d0d4f4adab8cc0f4c5ee77d5e78a8aa551` |
| startup-failure-analysis.json | 1950 | `1e07fdb437731f85b648599f2306d9423cb1f5867c878dd6fb6975f46d2b568c` |
| startup-raw-guard-evidence/Makefile | 138355 | `6bcf7d0f328edc60f379b078886247e5ecbca05422e4792af5192011c00fe017` |
| startup-raw-guard-evidence/authenticate.log | 79 | `cf723306c3900340d82bbcef61f6169d0abf28b09745d9c35c656af51488240d` |
| startup-raw-guard-evidence/build-artifacts.tsv | 435 | `11811697232a5f7a4d3bf09f1c4efcb794f7e444a2284ec7b84274eea621a377` |
| startup-raw-guard-evidence/build-driver.log | 207 | `2bf290838c28c470b59c4b6750a132e1a0e71885c630447eb46d4b7906188fa9` |
| startup-raw-guard-evidence/build-flags.log | 459 | `851d5f3735589979e31f5afa39e47f1916d6ba3ae1aa3e7cf86eeb6d2be76185` |
| startup-raw-guard-evidence/build-inputs.json | 654730 | `368b62809ae94afb10ac8d6d80dca2f180a6fdf1110fa3669791bc151ad867eb` |
| startup-raw-guard-evidence/build-libraries.tsv | 956 | `f470df9eca669ac9dccd8373c697beb423dd952a835752ddbe0952166573fc7e` |
| startup-raw-guard-evidence/build-profile.tsv | 1785 | `eb923e1a28d7e88ee2ec95c7be06bc39fd261e1700901c0936c3a9f26bcfdeee` |
| startup-raw-guard-evidence/build.log | 69066 | `8f4ab1de1ac6818730c1b967fc886b9aee0acb9e787c06d7727c141ee53fcb93` |
| startup-raw-guard-evidence/compiler.log | 105 | `3e1b0c72b1bd6d38130819611daa2586dd64b74789b4e3216d05344515e137f7` |
| startup-raw-guard-evidence/config.h | 49826 | `3655e2cf38b6c679703b42c47f9d32283df927b9dccbdfecfbff74acdea77dad` |
| startup-raw-guard-evidence/config.log | 365288 | `ba12ee096bfbba388f79b1d05b0aaffcaa0724848045a0004ab6236be7154578` |
| startup-raw-guard-evidence/config.status | 64240 | `ee0b3a843bde11d8df9442b34ff1103a5f5de0891b175c38d00fe7b7672f0e2b` |
| startup-raw-guard-evidence/diagnostic-Makefile | 138327 | `6384b7e047127c066bda95f57f07a68c275403fa9808b2a8f83a2870d1ade731` |
| startup-raw-guard-evidence/diagnostic-build-artifacts.tsv | 435 | `3ec5de746a947e5b30c87443a1223b8b536c5a1a7419242601c58823d2bb5b29` |
| startup-raw-guard-evidence/diagnostic-build-driver.log | 639 | `8317479541453b6db906d4cdeec04416ffe8b9cf0ca0cc4ceea6ab7ab8fb44a3` |
| startup-raw-guard-evidence/diagnostic-build-flags.log | 456 | `c38c880be1b7c048eb195ea07571ed9bd451b412fbc5b51a1ed85a232ab9dbc6` |
| startup-raw-guard-evidence/diagnostic-build-inputs.json | 654730 | `368b62809ae94afb10ac8d6d80dca2f180a6fdf1110fa3669791bc151ad867eb` |
| startup-raw-guard-evidence/diagnostic-build-libraries.tsv | 956 | `f470df9eca669ac9dccd8373c697beb423dd952a835752ddbe0952166573fc7e` |
| startup-raw-guard-evidence/diagnostic-build-profile.tsv | 1818 | `65bb877f9a6b7587c1cbfa5a3e2a54c22da3f4a0dadab55846b7d82743c61f2d` |
| startup-raw-guard-evidence/diagnostic-build.log | 60957 | `e9b2b80b97ea3a76533666ae050473c45f6a854648c95a66813db89c1d184383` |
| startup-raw-guard-evidence/diagnostic-compiler.log | 105 | `3e1b0c72b1bd6d38130819611daa2586dd64b74789b4e3216d05344515e137f7` |
| startup-raw-guard-evidence/diagnostic-config.h | 49826 | `3655e2cf38b6c679703b42c47f9d32283df927b9dccbdfecfbff74acdea77dad` |
| startup-raw-guard-evidence/diagnostic-config.log | 361771 | `d37ea2df00745799653b822aca584a3387e65ce6a138060fa3764bfaedb797da` |
| startup-raw-guard-evidence/diagnostic-config.status | 64181 | `ecd9cb8fcadd00a424ae2e58c0ec1a8a08d975c5628ac8283698316e83928eda` |
| startup-raw-guard-evidence/diagnostic-control-after.tsv | 435 | `11811697232a5f7a4d3bf09f1c4efcb794f7e444a2284ec7b84274eea621a377` |
| startup-raw-guard-evidence/diagnostic-header-limits.log | 27325 | `6e9b52a414759ae7ec7cb06e2d47cce01b8d0f0d5b12b0a5fb87deb60efb53f7` |
| startup-raw-guard-evidence/diagnostic-libtool | 352070 | `51e5627a0e6b4ca4d83120169cc56b2e85759cf33ce776a542a943b17ac95159` |
| startup-raw-guard-evidence/diagnostic-linker.log | 41 | `0c2636b6e7917e995c4ca8dadf6741ab7ee6bc6615bd4f183ce232ba6f22ac77` |
| startup-raw-guard-evidence/diagnostic-patched-after.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| startup-raw-guard-evidence/diagnostic-rebuilt-ldd.log | 1941 | `122c310984d6047ffc2ba020252b38655b0243272bc9bc0c72eb5e4eef92ee87` |
| startup-raw-guard-evidence/diagnostic-rebuilt-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| startup-raw-guard-evidence/diagnostic-release-after.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| startup-raw-guard-evidence/diagnostic-stock-ldd.log | 1713 | `67fe75a6c9791f450eb47e00da7fe87c6d3efbf0427eda22ab8a4dbf7c9f95cf` |
| startup-raw-guard-evidence/diagnostic-stock-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| startup-raw-guard-evidence/diagnostic-tools-after.tsv | 1482 | `fb1460915faf1f5a763e4a18086b0d231735c254196b78f425378cd96b4554a8` |
| startup-raw-guard-evidence/extract-patched.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| startup-raw-guard-evidence/failure-captured-stderr.log | 196 | `449eea84bad9b6fa4cc063b9ced58a821a396f41584e12859c729706464a4939` |
| startup-raw-guard-evidence/guard.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| startup-raw-guard-evidence/libtool | 352070 | `51e5627a0e6b4ca4d83120169cc56b2e85759cf33ce776a542a943b17ac95159` |
| startup-raw-guard-evidence/linker.log | 41 | `0c2636b6e7917e995c4ca8dadf6741ab7ee6bc6615bd4f183ce232ba6f22ac77` |
| startup-raw-guard-evidence/patch-apply.log | 234692 | `a198cfbdef8be8a8499542512d9d403b8cf79b2721236114e77f61b439c0a081` |
| startup-raw-guard-evidence/patch-check.log | 234692 | `a198cfbdef8be8a8499542512d9d403b8cf79b2721236114e77f61b439c0a081` |
| startup-raw-guard-evidence/patched-after.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| startup-raw-guard-evidence/patched.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| startup-raw-guard-evidence/profile.tsv | 1066 | `ef0e0566e5a3ed097768f7e4f7dbe5c14a4f57c19443f1297ddc44268f8f5bd8` |
| startup-raw-guard-evidence/rebuilt-ldd.log | 1875 | `9602a0fdd5f03bf7bca965b5ca6fe399f143cdc0032315b14ff9bd3bc815e747` |
| startup-raw-guard-evidence/rebuilt-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| startup-raw-guard-evidence/release-after.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| startup-raw-guard-evidence/release.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| startup-raw-guard-evidence/startup-control-after.tsv | 435 | `11811697232a5f7a4d3bf09f1c4efcb794f7e444a2284ec7b84274eea621a377` |
| startup-raw-guard-evidence/startup-diagnostic-after.tsv | 435 | `3ec5de746a947e5b30c87443a1223b8b536c5a1a7419242601c58823d2bb5b29` |
| startup-raw-guard-evidence/startup-driver.json | 25626 | `6fb9da69c7d114fc26cd20e5f792c7b8ab588cc2e17ccbd8b2cc9590aba35142` |
| startup-raw-guard-evidence/startup-patched-after.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| startup-raw-guard-evidence/startup-release-after.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| startup-raw-guard-evidence/startup-tools-after.tsv | 1968 | `80795ac9802c1c7a0484dde5154337a828d34c67db1a3358eb3a33344388e37d` |
| startup-raw-guard-evidence/startup-tools-before.tsv | 1968 | `80795ac9802c1c7a0484dde5154337a828d34c67db1a3358eb3a33344388e37d` |
| startup-raw-guard-evidence/stock-ldd.log | 1713 | `bfc5bb50e45ac0bc9d88aed510f7762efa24edd0416855a3d05f6941ce790925` |
| startup-raw-guard-evidence/stock-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| startup-raw-guard-evidence/tamper-manifest.log | 39 | `d7e45910795e5b65eb709a9853675b47e207a9b82b7cebd5c49b61be7d11656e` |
| startup-raw-guard-evidence/tamper-patch.log | 39 | `d7e45910795e5b65eb709a9853675b47e207a9b82b7cebd5c49b61be7d11656e` |
| startup-raw-guard-evidence/targets.log | 36 | `12e6f5c0a7a87ee809df4622cbb7ff494841f7321c875841ea0e4ca2a651a9f2` |
| startup-raw-guard-evidence/trace-0-helper-0-stderr.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| startup-raw-guard-evidence/trace-0-helper-0-stdout.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| startup-raw-guard-evidence/trace-0-helper-1-stderr.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| startup-raw-guard-evidence/trace-0-helper-1-stdout.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| startup-raw-guard-evidence/trace-0-helper-2-stderr.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| startup-raw-guard-evidence/trace-0-helper-2-stdout.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| startup-raw-guard-evidence/trace-0-kdump.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| startup-raw-guard-evidence/trace-0-native.ktrace | 64 | `28bb1972616686c7fcaefca015f4de9dc698e6d5ec57788b734e6db3c0546ff7` |
| startup-raw-guard-evidence/trace-0-stderr.log | 196 | `449eea84bad9b6fa4cc063b9ced58a821a396f41584e12859c729706464a4939` |

### traced-startup: `57926a37-74a3-4413-adcb-2caf8081c839`

Fresh native run `2026-10-12T16:25:18.821207+00:00` through `2026-10-12T16:59:16.294314+00:00` UTC. Original outer exit **0**, `passed=true`; separate admission **true**. Original error: `none`. Independent analysis error: `none`. Originals remain unchanged.

Guest: OpenBSD 7.9 AMD64, 2 TCG CPUs / 2 GiB, restricted user networking and loopback fixture SSH only. Bootstrap revoked: `True`. Protocol cases: **11**; security cases: **16**. Source unchanged: `True`; base image unchanged: `True`.

Image SHA-256 `84bd3eb636fdcfbb10f710ffd9b65cd056f31bc0b3560cd9ae4630074f86b062`; QEMU SHA-256 `25afcb2986e4a0f2c567de17273f55de3c99792b78a07c99e923bb62024c088f`; QEMU version `QEMU emulator version 11.1.1`. Reviewed patch/reboot receipt: signature `True`, installed `34`, pending `0`, new boot `True`.

Original complete outer stdout/stderr: 64938 bytes / SHA-256 `58bbc72b9f7cc7e58b482603a80af13b70edbd38b0bec027583144ed5783bec2`.

Original ordered native result/postcondition markers (successful prerequisites do not turn a failure report into a normal pass):

```text
RESULT	unbound-source-authenticated	PASS
RESULT	unbound-source-reconstructed	PASS
RESULT	unbound-private-build	PASS
RESULT	diagnostic-native-build	PASS
RESULT	untraced-startup-controls	PASS
RESULT	traced-startup-controls	PASS
STARTUPROOT	/var/dns-lab-startup.XwHWeCkv	ABSENT
BUILDPATHS	ABSENT
RESULT	unbound-source-cleanup	PASS
RESULT	unbound-build-cleanup	PASS
RESULT	diagnostic-build-cleanup	PASS
RESULT	untraced-startup-cleanup	PASS
RESULT	traced-startup-cleanup	PASS
```

Original driver: **10 attempted arms / 2 traces**, owned daemon path absent `True`, inherited parent FD soft/hard `6144/6144`; error ``.

| Arm | Actual exit / signal | Started / reaped / group absent | Original error |
|---|---|---|---|
| stock | 0 / 0 | True / True / True | `none` |
| unchanged | 0 / 0 | True / True / True | `none` |
| default | 0 / 0 | True / True / True | `none` |
| off | 0 / 0 | True / True / True | `none` |
| on | 0 / 0 | True / True / True | `none` |
| empty | 1 / 0 | False / True / True | `none` |
| case | 1 / 0 | False / True / True | `none` |
| invalid | 1 / 0 | False / True / True | `none` |
| traced-off | 0 / 0 | True / True / True | `none` |
| traced-on | 0 / 0 | True / True / True | `none` |
Trace mode `1`, PID/TID `31507/265247`, sampled polls `6`, cleared `True`, passed `True`; original error ``. Raw SHA-256 `1a976791b41e7104557d7e16e3c7d4b9f61cc5d6895f18c11e4cccb9181ea367`; decoder `bf23cb6ec2e1299367786dfb4d190767c43210f05baffaeca9514fbe1bcf435b`; stderr `b597170df839be1f35c4dc28cf926a443b528fe5aa9740bfd27d237b036c7d60`.

| Native checkpoint | Exact profile / thread | Child FD-2 device / inode / mode / access / size | Parent held FD / access / size |
|---|---|---|---|
| Before | `31507 33060 31507 53 53 53 53 53 53 53 12 0 1971592 S` / `31507 33060 265247` | `4,4 / 1840331 / 100600 / w / 196` | `3 / we / 196` |
| Attached | `31507 33060 31507 53 53 53 53 53 53 53 12 80000216 1971592 S` / `31507 33060 265247` | `4,4 / 1840331 / 100600 / w / 196` | `3 / we / 196` |

Direct-launch empty pledge/chroot observations and inherited FD bounds do not establish a complete post-start resource or production confinement profile.

| Owned helper PID / fixed argv | Actual exit / reaped / group absent | Complete stdout bytes / SHA-256 | Complete stderr bytes / SHA-256 |
|---|---|---|---|
| 98997 / `/usr/bin/ktrace -a -t cui -f /var/dns-lab-startup.XwHWeCkv/trace-off/native.ktrace -p 31507` | 0 / True / True | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| 31614 / `/usr/bin/ktrace -c -f /var/dns-lab-startup.XwHWeCkv/trace-off/native.ktrace` | 0 / True / True | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| 79935 / `/usr/bin/kdump -H -T -n -d -x -m 128 -t cui -f /var/dns-lab-startup.XwHWeCkv/trace-off/native.ktrace` | 0 / True / True | 238986 / `bf23cb6ec2e1299367786dfb4d190767c43210f05baffaeca9514fbe1bcf435b` | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
Trace mode `2`, PID/TID `71611/427261`, sampled polls `4`, cleared `True`, passed `True`; original error ``. Raw SHA-256 `cb1995bc7dbdfcfee81f2aa6cc3e0df49d84cc50abcb6ebce8779d631474d428`; decoder `f24a902c942a669e894a225184614d2134d88022fc75d22cd76071fdb8d1b49c`; stderr `3cec61e5a0a2df581a1e85ffbaafa30ed54e20ca243182767043c694934bce98`.

| Native checkpoint | Exact profile / thread | Child FD-2 device / inode / mode / access / size | Parent held FD / access / size |
|---|---|---|---|
| Before | `71611 33060 71611 53 53 53 53 53 53 53 12 0 1971592 S` / `71611 33060 427261` | `4,4 / 1840337 / 100600 / w / 196` | `3 / we / 196` |
| Attached | `71611 33060 71611 53 53 53 53 53 53 53 12 80000216 1971592 S` / `71611 33060 427261` | `4,4 / 1840337 / 100600 / w / 196` | `3 / we / 196` |

Direct-launch empty pledge/chroot observations and inherited FD bounds do not establish a complete post-start resource or production confinement profile.

| Owned helper PID / fixed argv | Actual exit / reaped / group absent | Complete stdout bytes / SHA-256 | Complete stderr bytes / SHA-256 |
|---|---|---|---|
| 47583 / `/usr/bin/ktrace -a -t cui -f /var/dns-lab-startup.XwHWeCkv/trace-on/native.ktrace -p 71611` | 0 / True / True | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| 68436 / `/usr/bin/ktrace -c -f /var/dns-lab-startup.XwHWeCkv/trace-on/native.ktrace` | 0 / True / True | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| 5266 / `/usr/bin/kdump -H -T -n -d -x -m 128 -t cui -f /var/dns-lab-startup.XwHWeCkv/trace-on/native.ktrace` | 0 / True / True | 239021 / `f24a902c942a669e894a225184614d2134d88022fc75d22cd76071fdb8d1b49c` | 0 / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
Strict original normal analysis replay matched the retained diagnostic-build receipt. Matched compilation, untraced and traced controls passed: `True/True/True`.

VM PID `87809`: actual return `0`, escalation `False`, verified teardown `True`; independently observed PID/group absence `True`; cleanup error `none`.

| Immutable original artifact | Bytes | SHA-256 |
|---|---:|---|
| report.json | 64319 | `2866e6461d973456f259fa4e89f4be67121c7e8431bc10664c96cfabd581c6c1` |
| teardown.json | 79 | `ae9ff4f271edd1ac5dece4f13d82c0b8c3853cfa84cd26da206a86fcdabb1838` |
| teardown.started.json | 15 | `f8accef371dc9377daa4658a6382c636c75ea6ddf9dfc977044cb01c251a98ba` |
| native.log | 2401 | `5b65a4cf5fb81a3de5fe741682189df5b21321959c005db7209e21a9ee11e876` |
| security.log | 9452 | `e608ab317378d60b08871814a8bd9312f40292d7b7545fb2e65fb31ac018d45d` |
| patch.log | 2841 | `25a886097a8498241452b3ddd827bbc20b70af755cca0b9ee8b67c5fb2a187dd` |
| traced-startup.log | 6016981 | `50199335a9f94000f1383759ae8de47ef2aeb022142725fff6be6e605bdfb77a` |
| unbound-build | 5811655 | `5481eeffa64bc8fe01b14c68aa9288ca0aef43bb163664f020deca587f02ec46` |
| unbound-source | 5020124 | `fc0cd0d5758de75c38a62cfbf0a6d283afadf5e6b1118bad136ebcff91d92b2d` |
| unbound-source-input.tar | 217640960 | `01d7bc1206c69837576cd003523b702be417fe17981f5dbac80413a7148397e1` |
| traced-startup-evidence/Makefile | 138355 | `265b1446b8c1c9f5516f0451008918f6219253406a00e00c14b3d8b06deea938` |
| traced-startup-evidence/authenticate.log | 79 | `cf723306c3900340d82bbcef61f6169d0abf28b09745d9c35c656af51488240d` |
| traced-startup-evidence/build-artifacts.tsv | 435 | `b91732656a9601b895fcdbe834b5e194712eb991b986c58ed752128372156c55` |
| traced-startup-evidence/build-driver.log | 206 | `fc6e6851e4830fa31b85315824f63c7a1eae931c06528c413f03ace309a0fe9e` |
| traced-startup-evidence/build-flags.log | 459 | `8f3a2a6fc30612c603627b6af5792377621e186c095798e95f3905b035f1168a` |
| traced-startup-evidence/build-inputs.json | 654730 | `368b62809ae94afb10ac8d6d80dca2f180a6fdf1110fa3669791bc151ad867eb` |
| traced-startup-evidence/build-libraries.tsv | 956 | `b9b8d4175170503172f0402490cba77c498c948a7ced9482aefb9ee08970466f` |
| traced-startup-evidence/build-profile.tsv | 1785 | `cbf9f99f00831e5903a0f4951a3969b91e69b7bffaaa87be5904b0dc489bf502` |
| traced-startup-evidence/build.log | 69066 | `98b4d63a81929e24e92fea7a558f1585cd5363f8dc64052780b7dc0caeb0ef5c` |
| traced-startup-evidence/compiler.log | 105 | `3e1b0c72b1bd6d38130819611daa2586dd64b74789b4e3216d05344515e137f7` |
| traced-startup-evidence/config.h | 49826 | `3655e2cf38b6c679703b42c47f9d32283df927b9dccbdfecfbff74acdea77dad` |
| traced-startup-evidence/config.log | 365288 | `c4d0ef139088272e82bad2dd2a1fda9e2a68770fd8518b7d933a4b1dc02220d2` |
| traced-startup-evidence/config.status | 64240 | `0b815645cd8188197673f180b4da4e302e70ea812a327bd7b246ad51aa024b59` |
| traced-startup-evidence/diagnostic-Makefile | 138327 | `d2efd5cf83e4aeb88dd65fbdee960c6de2438a975fee16426b84f3ba4a8599f8` |
| traced-startup-evidence/diagnostic-build-artifacts.tsv | 435 | `213355c417f92531a0a64d52305cf2dee165cbb6e1179d43ccc2a771ae2a6fd6` |
| traced-startup-evidence/diagnostic-build-driver.log | 637 | `385f8cffed69cab7c4465afb4cf77c902e6ef631e013e93684489dc99a91a9c0` |
| traced-startup-evidence/diagnostic-build-flags.log | 456 | `739278c89716cdaad94526032e382da4847adeebf1bc973ee4fe53021381304e` |
| traced-startup-evidence/diagnostic-build-inputs.json | 654730 | `368b62809ae94afb10ac8d6d80dca2f180a6fdf1110fa3669791bc151ad867eb` |
| traced-startup-evidence/diagnostic-build-libraries.tsv | 956 | `b9b8d4175170503172f0402490cba77c498c948a7ced9482aefb9ee08970466f` |
| traced-startup-evidence/diagnostic-build-profile.tsv | 1818 | `3da6dfe8968b8782b6cc271fe4c8337301be92d28a6099e1d4a92562c1dd2be2` |
| traced-startup-evidence/diagnostic-build.log | 60957 | `4feba814373dbb947b00181931cfd44662d574a77965e88a7275795e13d5dca5` |
| traced-startup-evidence/diagnostic-compiler.log | 105 | `3e1b0c72b1bd6d38130819611daa2586dd64b74789b4e3216d05344515e137f7` |
| traced-startup-evidence/diagnostic-config.h | 49826 | `3655e2cf38b6c679703b42c47f9d32283df927b9dccbdfecfbff74acdea77dad` |
| traced-startup-evidence/diagnostic-config.log | 361771 | `0724a354e19912bc922089aa6821c481e62ee2265d0b031adc265b1ac04bba2f` |
| traced-startup-evidence/diagnostic-config.status | 64181 | `5b77c993450d6fabeee81977904b8b4fbeab7e56b25b7de8f52da342027eb94f` |
| traced-startup-evidence/diagnostic-control-after.tsv | 435 | `b91732656a9601b895fcdbe834b5e194712eb991b986c58ed752128372156c55` |
| traced-startup-evidence/diagnostic-header-limits.log | 27325 | `6e9b52a414759ae7ec7cb06e2d47cce01b8d0f0d5b12b0a5fb87deb60efb53f7` |
| traced-startup-evidence/diagnostic-libtool | 352070 | `51e5627a0e6b4ca4d83120169cc56b2e85759cf33ce776a542a943b17ac95159` |
| traced-startup-evidence/diagnostic-linker.log | 41 | `0c2636b6e7917e995c4ca8dadf6741ab7ee6bc6615bd4f183ce232ba6f22ac77` |
| traced-startup-evidence/diagnostic-patched-after.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| traced-startup-evidence/diagnostic-rebuilt-ldd.log | 1941 | `e06bb36ce86fe0f3d04bfc8cf4369f20477f7579cabb125c5f018b836f071d78` |
| traced-startup-evidence/diagnostic-rebuilt-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| traced-startup-evidence/diagnostic-release-after.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| traced-startup-evidence/diagnostic-stock-ldd.log | 1713 | `39b78d66ea67e981e0a905ae548acc0281bf5aab696fef6a857e746423f8928a` |
| traced-startup-evidence/diagnostic-stock-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| traced-startup-evidence/diagnostic-tools-after.tsv | 1482 | `fb1460915faf1f5a763e4a18086b0d231735c254196b78f425378cd96b4554a8` |
| traced-startup-evidence/extract-patched.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| traced-startup-evidence/guard.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| traced-startup-evidence/libtool | 352070 | `51e5627a0e6b4ca4d83120169cc56b2e85759cf33ce776a542a943b17ac95159` |
| traced-startup-evidence/linker.log | 41 | `0c2636b6e7917e995c4ca8dadf6741ab7ee6bc6615bd4f183ce232ba6f22ac77` |
| traced-startup-evidence/patch-apply.log | 234692 | `a198cfbdef8be8a8499542512d9d403b8cf79b2721236114e77f61b439c0a081` |
| traced-startup-evidence/patch-check.log | 234692 | `a198cfbdef8be8a8499542512d9d403b8cf79b2721236114e77f61b439c0a081` |
| traced-startup-evidence/patched-after.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| traced-startup-evidence/patched.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| traced-startup-evidence/profile.tsv | 1066 | `44bf38ed22ca2aca1624d3e21c6992c22ff3316f0c1dfcf55b58ca8943d256e0` |
| traced-startup-evidence/rebuilt-ldd.log | 1875 | `e601c5e127782a078173b69df38f4e290b5990934bdf81e891e44fdadac6b08f` |
| traced-startup-evidence/rebuilt-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| traced-startup-evidence/release-after.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| traced-startup-evidence/release.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| traced-startup-evidence/startup-control-after.tsv | 435 | `b91732656a9601b895fcdbe834b5e194712eb991b986c58ed752128372156c55` |
| traced-startup-evidence/startup-diagnostic-after.tsv | 435 | `213355c417f92531a0a64d52305cf2dee165cbb6e1179d43ccc2a771ae2a6fd6` |
| traced-startup-evidence/startup-driver.json | 2112193 | `4a444ba3aa7846bec9314ec352c7f5b0d9c055ee88422ce70b7ffd16845493e6` |
| traced-startup-evidence/startup-patched-after.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| traced-startup-evidence/startup-release-after.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| traced-startup-evidence/startup-tools-after.tsv | 1968 | `80795ac9802c1c7a0484dde5154337a828d34c67db1a3358eb3a33344388e37d` |
| traced-startup-evidence/startup-tools-before.tsv | 1968 | `80795ac9802c1c7a0484dde5154337a828d34c67db1a3358eb3a33344388e37d` |
| traced-startup-evidence/stock-ldd.log | 1713 | `0f50f6007adf8b2011db6b03b64748eff7e3348bc4e94e43708a4ee28bec4cb5` |
| traced-startup-evidence/stock-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| traced-startup-evidence/tamper-manifest.log | 39 | `d7e45910795e5b65eb709a9853675b47e207a9b82b7cebd5c49b61be7d11656e` |
| traced-startup-evidence/tamper-patch.log | 39 | `d7e45910795e5b65eb709a9853675b47e207a9b82b7cebd5c49b61be7d11656e` |
| traced-startup-evidence/targets.log | 36 | `12e6f5c0a7a87ee809df4622cbb7ff494841f7321c875841ea0e4ca2a651a9f2` |
| traced-startup-evidence/trace-0-kdump.log | 238986 | `bf23cb6ec2e1299367786dfb4d190767c43210f05baffaeca9514fbe1bcf435b` |
| traced-startup-evidence/trace-0-native.ktrace | 302581 | `1a976791b41e7104557d7e16e3c7d4b9f61cc5d6895f18c11e4cccb9181ea367` |
| traced-startup-evidence/trace-0-stderr.log | 561 | `b597170df839be1f35c4dc28cf926a443b528fe5aa9740bfd27d237b036c7d60` |
| traced-startup-evidence/trace-1-kdump.log | 239021 | `f24a902c942a669e894a225184614d2134d88022fc75d22cd76071fdb8d1b49c` |
| traced-startup-evidence/trace-1-native.ktrace | 302581 | `cb1995bc7dbdfcfee81f2aa6cc3e0df49d84cc50abcb6ebce8779d631474d428` |
| traced-startup-evidence/trace-1-stderr.log | 561 | `3cec61e5a0a2df581a1e85ffbaafa30ed54e20ca243182767043c694934bce98` |

## Remaining qualification and review boundary

An ignored receipt formatter initially selected the raw-guard idempotence journal
for the normal-run UUID and rejected the mismatch before writing this receipt. Its
mode selection was corrected and every original artifact hash was rechecked. The
error affected documentation generation; no native artifact was changed.

Missing fresh sequence runs: none. Original failed reports remain failed; a separate admitted failure is not a normal control pass.

Both fixed failure postconditions and the subsequent third fresh normal repeat qualify this bounded #127 component. Complete post-start resource limits, CONTROL-03 as a whole, packet/capability, budgets, historical failures, production confinement, backend adoption and M1/stability/personal-use acceptance remain open.

A documentation-only receipt descendant preserves all executed inputs without rebinding these original source candidates. Its final clean signed head/tree/base/title and make verify/signature/author-DCO checks are recorded in the open PR. No live service, installed product, shipped resolver patch or network cutover is qualified.
