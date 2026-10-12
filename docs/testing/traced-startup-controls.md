# Native traced no-query startup controls

Scope: [#119](https://github.com/gonz0w/nomvium/issues/119), the two traced
`off`/`on` controls in [CONTROL-02](../milestones/M1/NATIVE-BUILD-CONTROL-TDD.md),
PROBE-07/PROBE-08/M1-09. Parent [#55](https://github.com/gonz0w/nomvium/issues/55)
retains native injected failures and the complete post-start resource profile;
[#56/#57](../milestones/github-roadmap-index.md) retain packet/emission/serving
and capability acceptance. This is authorized isolated M1 research, with no
installation, production patch adoption or live network changes.

## Lifecycle and authentication

`tools/dns-lab.py --traced-startup` creates the existing restricted disposable
OpenBSD guest, authenticates installed-key patches/source and completes fresh
unchanged and diagnostic five-executable builds. It repeats all eight
[untraced baseline controls](untraced-startup-controls.md), then runs two traced
controls using that same diagnostic executable and fixed loopback configuration.
No DNS queries are sent to these controls. Their expected USER activity is zero;
that cannot qualify successful resolver emissions.

The [startup driver](../../tools/unbound-build/startup.go) calls the merged
[collector](startup-trace-collector.md) only after independently observed startup.
Its serial lifecycle callbacks attach before SIGTERM, finish at a terminal
unreaped child, or abort before final group signaling and `Wait`. Actual zero
exit, resolver/helper reap and independent PID/group absence remain required.
A collection error stays failed even if cleanup succeeds. The existing eight-arm
receipt/analyzer remains separate and cannot acquire traced acceptance implicitly.

Native `fstat` distinguishes the parent's Go-held writable close-on-exec capture
(`we`) from the child's duplicated writable FD 2 (`w`). Validate those access flags
separately, then match device/inode/mode; never discard the close-on-exec bit.
Native `ps -H`, child/parent `fstat`, exact zero/attached trace flags and held
stderr descriptor observations qualify the adapter's real input format. Native
`ktrace`, `kdump` and installed `sys/ktrace.h` are hashed before/after the controls;
the header must match the authenticated matched-build input inventory. Native
preprocessor output supplies syscall/sysret/I/O/USER/root/inheritance mask values.
This combines source/tool provenance with full original raw bytes and the owned
fixed decoder command; a caller-supplied text hash alone authenticates no trace.

[The host analyzer](../../tools/traced-startup-report.py) strictly admits both
complete matched builds, source/config/tool/binary lineage, eight original arms,
two additional unique owned arms, pre/post metadata, raw/decoded/stderr hashes,
three fixed bounded helpers per trace, file clear, actual orderly exit and all
owned path/VM postconditions. It replays original decoded/stderr bytes through
the same pinned Go checker on the host, including the complete successful FD-2
summary write, ordinary syscall/I/O envelope, zero USER and terminal `exit(0)`.
A semantic replay supplies consistency; native file/tool/provenance observations
supply the independent authentication. Exported original JSON and binary trace,
decoder and stderr artifacts remain local, with public hashes in the receipt.

## Bounds and remaining work

Retain the existing build/control bounds: ten-second startup/shutdown waits,
thirty-second/300-poll collector window, exclusive 8-MiB raw, 16-MiB decoded,
2-MiB stderr and 64-KiB metadata/helper-stderr admission. Each fixed trace helper
has a one-second command deadline and separate bounded output/reap/absence waits.
The shell's independent 300-second control watchdog retains a 120-MiB JSON-log
limit and 120-MiB cumulative artifact-export admission, below the outer 128-MiB
transport limit. The enlarged JSON cap retains duplicated decoder/helper originals
instead of silently truncating them at the old 2-MiB builder log limit. This is
an aggregate evidence admission bound, not a claim that kernel trace growth can
never overshoot between samples. The Go loop samples every 20 ms between bounded
native metadata commands; those serial commands can delay the next sample. The
outer watchdog samples once per second. Cadence and guard overshoot under pressure
still require the separate native small-guard/interruption qualification in #55.

Portable lifecycle tests require callbacks before reaping and preserve original
attachment, collection and guard errors. Host analyzer regressions reject wrong
modes/counts, drifted tools/header/builds, inherited tracing, changed native routing,
filtered decoder output, unsuccessful writes, altered exits and unknown cleanup.
Synthetic raw bytes in these tests are not native trace authentication.

Candidate execution and failed attempts are recorded below after freezing a clean
signed implementation. Cross-build/portable success supplies no native acceptance.
The complete post-start FD/resource profile, forced native interruption/small-guard
runs, packet joins, actual emissions, diagnostic serving/capability matrix, historical
EOF/25/460 SERVFAIL, recovery, backend selection, production confinement, load/soak
and explicit personal-use stability acceptance remain open.

## Original native descriptor admission failure

The first run `83945720-a83a-4908-85b0-2d7e5ada8cf0` on signed source
`e7e4ed085171b9db128c096fc27fe6f31d34bfcb`, tree
`ca697052579cc7f57508561cc615933deb745574`, base
`6cdd7b5e05f5bd10a425184d8fdb2d6bd5bad8de` ran
`2026-10-12T00:29:52.408448+00:00` through
`2026-10-12T01:16:43.836820+00:00` UTC. Both complete builds and all eight
baseline arms passed, but traced-off PID 9503 was rejected before attachment:
`stderr descriptor shape/inode/mode/routing disagreement`. No ktrace helper ran,
no trace was attached, raw capture remained empty, and traced-on never ran.
The started traced-off child was killed during owned cleanup (exit -1), reaped
and independently absent. This supplies no passing traced-control evidence.

The child FD 2 was `w`; parent PID 83796 held FD 3 as `we` for the same device
`4,4`, inode `1658891`, mode `100600`. The collector incorrectly required identical
access flags instead of validating the Go close-on-exec parent capture and its
exec-duplicated child descriptor separately. The correction requires parent `we`
and child `w`, preserving device/inode/mode/ownership and duplicate/namespace
checks. Portable regressions reject a missing parent close-on-exec bit and a child
that retains it. The native thread observation was TID 114082; no attached-thread
or trace-flag qualification is borrowed from this failed attempt.

The original report remains failed, with source/baseline unchanged and original
JSON/log/artifacts retained. Owned control/source/object/input paths were removed;
VM PID 11836 exited zero without escalation, independently verified absent together
with its group. Report SHA-256 `385aa8de504f8e31414ff37600638a98b3c507635aa153e723b77e45f89045c9`.
A fresh corrected candidate must repeat the complete native run.

## Original native capture replacement failure

The second run `10e87c5f-f226-43d6-b6ff-be7debf98bc5` on signed source
`22ac9dd967f3d0cb1796b878dc4088c453afb8cf`, tree
`b30316d0b36cbfc4e6e2ff11e7579e6237716836`, base
`6cdd7b5e05f5bd10a425184d8fdb2d6bd5bad8de` ran
`2026-10-12T01:21:24.469822+00:00` through
`2026-10-12T02:00:44.771090+00:00` UTC. Both complete builds, all eight baseline
arms and traced-off PID 68889/TID 451592 passed. Traced-on PID 18318/TID 229591
failed during attachment: the capture path temporarily disappeared. Its attachment
helper was killed (exit -1), reaped and independently absent; file-scoped clear
exited zero. The resolver was killed during owned cleanup (exit -1), reaped and
independently absent. No passing traced-on or complete two-control acceptance is
borrowed from this run.

Default ktrace file creation unlinks the pre-created capture before reopening it.
That breaks the collector's required capture identity and races with guards. The
fixed attachment now uses `-a` on the already exclusive, empty owned file, preserving
its inode. A behavioral regression exercises append versus replacement while the
guard checks the original identity; nonempty-file and swapped-inode rejection
remain required. The successful off arm cannot justify default file replacement: an
inode may be reused when a replacement completes before sampling.

The original failed report/logs/JSON/raw/decoded/stderr artifacts remain unchanged.
Owned control/source/object/input paths were removed; VM PID 45243 exited zero
without escalation and was independently absent with its group. Source and base
image remained unchanged. Report SHA-256
`f8b7041f2e1f90a7241065a4a1631d1aabbe4222665403a1e5853361f20a4d5c`.
A fresh corrected candidate must repeat the entire native run.

## Candidate-specific native receipt

Executed signed source `bff6ed6a4578ea6030f156e534b7bb40209dce87`, tree `c1d225668b1d7c110348ac27163d966cc24b9cad`, resolved base
`6cdd7b5e05f5bd10a425184d8fdb2d6bd5bad8de`; actual PR title `test(dns): qualify traced no-query startup controls`. The clean candidate passed
`make verify` (295 Python regressions, Go tests/vet, ShellCheck,
repository/link/license/configuration/secret checks and OpenBSD AMD64 cross-builds),
owned lifecycle/collector regressions, race and 30-second/two-worker routing fuzz
(1,866,775 executions). Trusted SSH signatures and author DCO were
verified separately. Verification ran `2026-10-12T02:04:15.827236+00:00` through `2026-10-12T02:05:28.327953+00:00`
UTC. Documentation-only descendants preserve every executed source input.

Fresh native run `d45bde76-ab15-4966-8b59-4984702b35e5` ran `2026-10-12T02:05:42.778702+00:00` through `2026-10-12T02:44:40.657268+00:00` UTC:
OpenBSD 7.9 AMD64, two CPUs, 2 GiB RAM and TCG, restricted user networking with
loopback SSH only. Bootstrap access was rotated/revoked and guest egress disabled.
Installed-key patches 001–034, source archive/patch authentication, tamper rejection
and full original reconstruction passed. All 11 stock
protocol and 16 security cases passed independently.

Both fresh private five-executable builds passed with the original BSD wrapper,
`-O2 -pipe`, default hooks, clang/LLD 19.1.7, matched configuration/features/library
closure and 4,667 unchanged supplied input entries.
The inventory is a conservative superset, not proof every header was read.
The original tree and separate 413-file/9,624,821-byte cumulative candidate retained
their authoritative identities. No new resolver patch was added.

| Build | Executable | Bytes | SHA-256 |
|---|---|---:|---|
| Unchanged | unbound | 1433008 | `25c193b7a5c3a1335e3e4a6aa07458e042e0e20c8858562b25152e14ba80983d` |
| Unchanged | unbound-checkconf | 1269984 | `f9c4aa12592931cecf5df40079a0f66572478f9aafc19648a3a893c25b1aa49d` |
| Unchanged | unbound-control | 1274608 | `550be0015ea8f6e2455ea12ed7e9de416f32f945876e74866615bff6214b89b2` |
| Unchanged | unbound-host | 1296912 | `c63987d34a37a53082e939d6ee46b0504501fec5a1094d22e3f2d5308951a1eb` |
| Unchanged | unbound-anchor | 1326104 | `4cff83068f59d26e8fd62fed31c8256447f48815e79c7547b11a32732de68498` |
| Diagnostic | unbound | 1456608 | `31e21b64e6752e9e373d9470caabf001edc8ba3e2525db75b0edf10662e91455` |
| Diagnostic | unbound-checkconf | 1293712 | `4482acc0730f97ea0dff635c334fb7c069887ad65291e7a58404bb89080fbef2` |
| Diagnostic | unbound-control | 1298392 | `026a11411f776a0a62f849c12460349b82f0c54a2216c6824071d361df81db93` |
| Diagnostic | unbound-host | 1320144 | `30244f78d83a392d1c118287287582173ef1d6f0e1c1b0ed3d2938a444d788c7` |
| Diagnostic | unbound-anchor | 1349032 | `38ef4e7d65b3a617584d0d1d28443b1cd9d9525866afb5714a7833bc14ab7658` |

The owned driver parent was PID 36847; independently looked-up `_unbound`
UID/GID were 53/53. Explicit inherited FD soft/hard limits were
6144/6144; observed `ps lim` remained the same soft-memory value
across all matched arms and is not a post-start FD-limit measurement.
Configuration SHA-256 `0d5c8be12d8ee881d95b42b6afe9db37202a9f3d7d165566e05525daddc6fa5c` binds the fixed
loopback-only port-15359, one-thread, no-recursion/direct-launch profile. Empty
chroot/pledge are fixture observations, with production confinement unqualified.

| Arm | Owned PID | Actual exit | Complete stderr bytes | SHA-256 |
|---|---:|---:|---:|---|
| stock | 10419 | 0 | 526 | `cd1c5a1327c9ccac36d42792149d658b0a60b24d9fd80764290de489e2083b97` |
| unchanged | 71863 | 0 | 526 | `c0d574d0e6805437c942cbc79dd71019f12bf7fcd216ca6ceb893244df2e8ead` |
| default | 76679 | 0 | 561 | `f5eb145de16829f36f5f458a45d285bf1ad3db953cc1a808ffc5b3e7a75174aa` |
| off | 25434 | 0 | 561 | `b7e8243df8b5c3b28407b18b9cc936d52bc8d66a15e292661433ecde0ea0a43c` |
| on | 47344 | 0 | 561 | `c5f75a4a8c605a559b1df7022895c941dde3d1827c6dd5f990cd53d626c605db` |
| empty | 7563 | 1 | 88 | `ebb9370acf63bf9865d60a1eb57ab139c1bfdf78941a7b07e0a231a0fe13d1da` |
| case | 94267 | 1 | 89 | `669921fba5036f63eaa9a9a3eff455777faab3c8fccb4c6bfc0c9e32f1b4a2c6` |
| invalid | 90878 | 1 | 89 | `22c58098242d909b51ae7ca4e54e24b3fd268a8bcb6de09ba448f23aab15f44b` |
| traced-off | 92965 | 0 | 561 | `f51075cea232ababee7da12121111ac0f56b5366c1521b3c0912f81983926292` |
| traced-on | 64746 | 0 | 561 | `dd9e4024a3aec32dfe45686487ede76be51927f5483289da2559e8bf21b2360d` |

Every arm was reaped with independently absent PID/group, group-signal errno zero
and no error. Valid arms observed startup then completed original shutdown; the
three invalid values rejected before startup. Stock/unchanged had no probe summary;
default/off/on had canonical mode 1/1/2 and all eight counters zero. The same
single diagnostic executable supplied every diagnostic arm.

Both traced arms independently observed one native thread, original zero trace
flags and root-set `0x80000216` after attachment, without inheritance. Native
parent/child regular-file descriptor rows and held `Stat` inode bound FD 2 to the
private stderr capture before and after attachment. Both full native envelopes
included one successful 35-byte summary `write(2,...)`, ordinary CALL/GIO/RET and
terminal `exit(0)`, with no USER/utrace. Host replay admitted those same original
bytes. File-scoped clear completed before resolver reaping; all three helpers per
arm exited zero, were reaped and had independently absent PID/groups.

| Mode | PID / native TID | Raw bytes / SHA-256 | Full decoder bytes / SHA-256 | Sampled polls |
|---|---|---|---|---:|
| 1 | 92965 / 530213 | 302413 / `a809d235af4d18403f4c66c87f062d2839867c51acd3878e844d836e56b29757` | 238819 / `f8496c05aa2e53232d7b47b3f713d8c39b6d02a8fd5450abc7d01d9f51f7555a` | 6 |
| 2 | 64746 / 612308 | 302581 / `2b920621992290cd218c456f1c5a92cc62e3ac3bba592fd6d53a2fb6eac63c91` | 239021 / `b1108aea36a227e2eb0111aa08f3971ff16822109d22416c1820ed92a70135ae` | 7 |

| Mode | Native FD-2 device / inode / mode | Parent held FD | Helper PIDs |
|---|---|---:|---|
| 1 | 4,4 / 1581131 / 100600 | 3 | 53419, 95449, 464 |
| 2 | 4,4 / 1581137 / 100600 | 3 | 78948, 94850, 93883 |

| Native control tool/input | SHA-256 before and after |
|---|---|
| /var/dns-lab-source-input/builder | `766dace7ad47ab6170524ac189ffd203c46984dad91b4be368feae7f977dee87` |
| /var/dns-lab-source-input/extractor | `505960f70bfe2ff4f18c27b61cd90c6fa13e14be4a0e438e1564b5814a3cfaca` |
| /usr/bin/signify | `f29045c0813293c5d3e6af36729eca0fb427c13b7e70d7201644ba1362b9ab2a` |
| /usr/bin/patch | `a24773006c60cb82eaed7fb8200c75cd76da6828ac4ec3c0ab6b97f6388f6c95` |
| /usr/sbin/unbound | `aa6b6f8b15dbbeda0cbe51c4b2d40d35bd194a49ea6d78c6ad510148c8f7cd68` |
| /usr/sbin/unbound-checkconf | `b6841d2b0423df0368d3d7edcd4da1f21ab7e1fa7faa62a0e80d8605da9a45b2` |
| /usr/sbin/unbound-control | `5bc435153b1e6f02d5d3a1e524d659072ab6eb0f0378d59155608094ac6d4e79` |
| /usr/bin/cc | `73dc85f4e36988e9478ab8fe2df0af486b9112400f94c35bdf4561d2153a40f8` |
| /usr/bin/ld | `fcfae1af5d4049357232bb54f1870408d6d508e1e8871173de535c7a0796aed3` |
| /usr/bin/make | `f131fe55e291ddc787ca0d4dbfb671139ad503847763d7c590967a2a2a4990f9` |
| /usr/bin/ar | `758762b5f4683edc9da82f5a37bfa5abf7130e503d2be38fc568ea9502f01dd1` |
| /usr/bin/ranlib | `758762b5f4683edc9da82f5a37bfa5abf7130e503d2be38fc568ea9502f01dd1` |
| /usr/bin/strip | `e9814850fdabec569f19b0ac45389dae8e5d969e62208743eb6b09eca114e902` |
| /usr/bin/yacc | `ef0d7e4ae66d3712b5485e822ffcc751cf033134a58c44351f87bc96659641e9` |
| /usr/bin/lex | `30a784145b07c0285a99e674d499dcbba7259d78bd422a2b8b7de25b18c6ee39` |
| /bin/ksh | `39962c1b2f2b665b0fb06954aa66681f97df47fcf64041c4eba2253e4c40cad3` |
| /bin/sh | `39962c1b2f2b665b0fb06954aa66681f97df47fcf64041c4eba2253e4c40cad3` |
| /usr/bin/ldd | `a863874655c6a0fe38ae90cc597844182e5a40b4f5bfeed87d09c022f4214aa1` |
| /bin/ps | `afd77007d5bc79f5f905ed0be5271ddbcf53ff3b020873f91263e1c6d4da2b5e` |
| /usr/bin/fstat | `35b468540045362663e573c3e80817688d844750756f633d87ecb2081a0da5b3` |
| /etc/login.conf | `84928e54776e3131b1c04a5dd87750111d0ffee6f07a6e0308403bcba718681f` |
| /usr/bin/ktrace | `363a4431d6e607195dc370dcfa80380c14f55f8442e4654305c3f3c311a6e6cd` |
| /usr/bin/kdump | `5500b6fe57ccc3f42d79d0681821882cffbf96c2fd9fe9acfc263d810a9372b5` |
| /usr/include/sys/ktrace.h | `0d99b9545eb80a63f5fb6f4e91ffd9ae59a7c4587257d4a5c9bb30864a682aaf` |

Both build/config/source/tool/library/executable postconditions remained unchanged;
owned daemon/control/source/object/input paths were absent. All eleven ordered
result/cleanup markers passed. Outer VM PID 81218 exited with
return code 0, escalation `False`,
verified teardown and separately observed PID/group absence. Source and baseline
image remained unchanged. Overall report `passed=true` admits this component only.

| Original artifact | Bytes | SHA-256 |
|---|---:|---|
| report.json | 63863 | `3e8ce948aa709ad9be1ffba02b5ec6efba775a0cc1e1f6d227f7bcb5ac6f084d` |
| teardown.json | 79 | `fc8d2798cd5516e2c367f88e23089858a5ee03d451c28526c34fc2826ca965c2` |
| native.log | 2401 | `41af32275d6ec770bf913685d86fc86b925f6ee8593d857db58443dd43763cf1` |
| security.log | 9630 | `dbfdf70594578dcddb5a7a4b2c340db6cff502e88fb77c1a8869919f88230680` |
| traced-startup.log | 6016328 | `1ebfed190ddb3904d8eff201060a2d6b9453326f6fd30bafb40e8fed5489c041` |
| unbound-build | 5757824 | `766dace7ad47ab6170524ac189ffd203c46984dad91b4be368feae7f977dee87` |
| unbound-source | 5020124 | `505960f70bfe2ff4f18c27b61cd90c6fa13e14be4a0e438e1564b5814a3cfaca` |
| unbound-source-input.tar | 217589760 | `b1ecfcf1131059734d56c1972007f943fe90e2544014cfa7c64b085436eaeb01` |
| traced-startup-evidence/Makefile | 138355 | `365a0d230b0f3cc8e249d45258a15bc3194ceb39a702146091a51ba08ec20cf8` |
| traced-startup-evidence/authenticate.log | 79 | `cf723306c3900340d82bbcef61f6169d0abf28b09745d9c35c656af51488240d` |
| traced-startup-evidence/build-artifacts.tsv | 435 | `d34548f6c2e29ed7d4c3b6e3fd4fe1d83a4b7d6da8cf6816280cadb02b99f9ea` |
| traced-startup-evidence/build-driver.log | 208 | `e0c8e7d8cab07693cd060517582197a7f7ef73c5016e90cc02a9ff9f43719771` |
| traced-startup-evidence/build-flags.log | 459 | `0852cc2a7c90b987e294641dc9daf719cb8d351e2d0bef1f6931e1953f552730` |
| traced-startup-evidence/build-inputs.json | 654730 | `368b62809ae94afb10ac8d6d80dca2f180a6fdf1110fa3669791bc151ad867eb` |
| traced-startup-evidence/build-libraries.tsv | 956 | `9b6f6a6ab7923ca05d09d28906a0c1cf60aa2c1320d578116ad7acee43cc7c9a` |
| traced-startup-evidence/build-profile.tsv | 1785 | `d3503ee8583ea03d2ceff4d204bfe8121877a1a866eb56d0989c5d1743973aeb` |
| traced-startup-evidence/build.log | 69066 | `0c4c855d79a5ac93af7b50669934e1d6387e4a88d7a9cd74e71ee38bee7daa8f` |
| traced-startup-evidence/compiler.log | 105 | `3e1b0c72b1bd6d38130819611daa2586dd64b74789b4e3216d05344515e137f7` |
| traced-startup-evidence/config.h | 49826 | `3655e2cf38b6c679703b42c47f9d32283df927b9dccbdfecfbff74acdea77dad` |
| traced-startup-evidence/config.log | 365288 | `3ad30a89e5542c420267f3a6288beec68e0d1148372de5b3328ef60734771d40` |
| traced-startup-evidence/config.status | 64240 | `ac4795eb6ee536a8055de0a7c2059320c915fa9f258eedf63b4c382c5bc95cdf` |
| traced-startup-evidence/diagnostic-Makefile | 138327 | `b74d01e9b52381b3e7374eed9b7727b6d89cd9c7e228aff87700349c63a6038f` |
| traced-startup-evidence/diagnostic-build-artifacts.tsv | 435 | `941b08ae697ff09c0a94ca79ebce2756f6ada089d1bd0e6a23b903579d46f13e` |
| traced-startup-evidence/diagnostic-build-driver.log | 638 | `782dfe1951e6d4868116c67479d70079f1a8f5c6e57df71e2ac331c2ae0618f2` |
| traced-startup-evidence/diagnostic-build-flags.log | 456 | `50dfe80cc6b51dbb5d58aa5c554059bd9256260a112295ace387cab99e6a8912` |
| traced-startup-evidence/diagnostic-build-inputs.json | 654730 | `368b62809ae94afb10ac8d6d80dca2f180a6fdf1110fa3669791bc151ad867eb` |
| traced-startup-evidence/diagnostic-build-libraries.tsv | 956 | `9b6f6a6ab7923ca05d09d28906a0c1cf60aa2c1320d578116ad7acee43cc7c9a` |
| traced-startup-evidence/diagnostic-build-profile.tsv | 1818 | `68cb764c6069af2e21215d471cba8afdd534a33c3c82f6b90e74f5d5eda4e920` |
| traced-startup-evidence/diagnostic-build.log | 60957 | `b838b4188ddd2b5e95ff880460c6cd981eee2b5cc91836934ea5793cd3f8b359` |
| traced-startup-evidence/diagnostic-compiler.log | 105 | `3e1b0c72b1bd6d38130819611daa2586dd64b74789b4e3216d05344515e137f7` |
| traced-startup-evidence/diagnostic-config.h | 49826 | `3655e2cf38b6c679703b42c47f9d32283df927b9dccbdfecfbff74acdea77dad` |
| traced-startup-evidence/diagnostic-config.log | 361771 | `a9f947f48b846df6bdc13c85cff31978e67ddbe6711292664043a98361f79247` |
| traced-startup-evidence/diagnostic-config.status | 64181 | `4dd10cde10b80cd703571abd013f1403117599bbc17cc18cd1f3b4fac1a18730` |
| traced-startup-evidence/diagnostic-control-after.tsv | 435 | `d34548f6c2e29ed7d4c3b6e3fd4fe1d83a4b7d6da8cf6816280cadb02b99f9ea` |
| traced-startup-evidence/diagnostic-header-limits.log | 27325 | `6e9b52a414759ae7ec7cb06e2d47cce01b8d0f0d5b12b0a5fb87deb60efb53f7` |
| traced-startup-evidence/diagnostic-libtool | 352070 | `51e5627a0e6b4ca4d83120169cc56b2e85759cf33ce776a542a943b17ac95159` |
| traced-startup-evidence/diagnostic-linker.log | 41 | `0c2636b6e7917e995c4ca8dadf6741ab7ee6bc6615bd4f183ce232ba6f22ac77` |
| traced-startup-evidence/diagnostic-patched-after.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| traced-startup-evidence/diagnostic-rebuilt-ldd.log | 1941 | `5647a18d781c5ca0900e99e18a9d81a118da04a19ec6ff9a59dbf497bb9c8532` |
| traced-startup-evidence/diagnostic-rebuilt-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| traced-startup-evidence/diagnostic-release-after.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| traced-startup-evidence/diagnostic-stock-ldd.log | 1713 | `6ec49f26ee77b94fbff939ba5596fb7dd6307bf17432f59ce871f000890cc4ff` |
| traced-startup-evidence/diagnostic-stock-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| traced-startup-evidence/diagnostic-tools-after.tsv | 1482 | `bb17cd173501c57bd197f8c27147ecaeea284088fdd67f45bd721765dc115ffc` |
| traced-startup-evidence/extract-patched.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| traced-startup-evidence/guard.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| traced-startup-evidence/libtool | 352070 | `51e5627a0e6b4ca4d83120169cc56b2e85759cf33ce776a542a943b17ac95159` |
| traced-startup-evidence/linker.log | 41 | `0c2636b6e7917e995c4ca8dadf6741ab7ee6bc6615bd4f183ce232ba6f22ac77` |
| traced-startup-evidence/patch-apply.log | 234692 | `a198cfbdef8be8a8499542512d9d403b8cf79b2721236114e77f61b439c0a081` |
| traced-startup-evidence/patch-check.log | 234692 | `a198cfbdef8be8a8499542512d9d403b8cf79b2721236114e77f61b439c0a081` |
| traced-startup-evidence/patched-after.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| traced-startup-evidence/patched.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| traced-startup-evidence/profile.tsv | 1066 | `f91aac38f68525dba17214bd88bde54ac88aed082dee37c279f65a82ea589fff` |
| traced-startup-evidence/rebuilt-ldd.log | 1875 | `a55164614c975bd35e754fb910c7c11725abd2cc57c0d1829bb566dfa397d8bc` |
| traced-startup-evidence/rebuilt-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| traced-startup-evidence/release-after.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| traced-startup-evidence/release.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| traced-startup-evidence/startup-control-after.tsv | 435 | `d34548f6c2e29ed7d4c3b6e3fd4fe1d83a4b7d6da8cf6816280cadb02b99f9ea` |
| traced-startup-evidence/startup-diagnostic-after.tsv | 435 | `941b08ae697ff09c0a94ca79ebce2756f6ada089d1bd0e6a23b903579d46f13e` |
| traced-startup-evidence/startup-driver.json | 2111537 | `1e4e49b93d7c3afd10009ca8ad795625bb44b11def4a748eb8bbe7202ccc6c0d` |
| traced-startup-evidence/startup-patched-after.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| traced-startup-evidence/startup-release-after.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| traced-startup-evidence/startup-tools-after.tsv | 1968 | `1d4a39e646c4aef51afdf59956d7c8e3e5b205248a80173809ebb01102f5ae6e` |
| traced-startup-evidence/startup-tools-before.tsv | 1968 | `1d4a39e646c4aef51afdf59956d7c8e3e5b205248a80173809ebb01102f5ae6e` |
| traced-startup-evidence/stock-ldd.log | 1713 | `fa45a9f12ccd862e6f30727184e154f4c260c8c007520c5cca66b3c5b4a1707a` |
| traced-startup-evidence/stock-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| traced-startup-evidence/tamper-manifest.log | 39 | `d7e45910795e5b65eb709a9853675b47e207a9b82b7cebd5c49b61be7d11656e` |
| traced-startup-evidence/tamper-patch.log | 39 | `d7e45910795e5b65eb709a9853675b47e207a9b82b7cebd5c49b61be7d11656e` |
| traced-startup-evidence/targets.log | 36 | `12e6f5c0a7a87ee809df4622cbb7ff494841f7321c875841ea0e4ca2a651a9f2` |
| traced-startup-evidence/trace-0-kdump.log | 238819 | `f8496c05aa2e53232d7b47b3f713d8c39b6d02a8fd5450abc7d01d9f51f7555a` |
| traced-startup-evidence/trace-0-native.ktrace | 302413 | `a809d235af4d18403f4c66c87f062d2839867c51acd3878e844d836e56b29757` |
| traced-startup-evidence/trace-0-stderr.log | 561 | `f51075cea232ababee7da12121111ac0f56b5366c1521b3c0912f81983926292` |
| traced-startup-evidence/trace-1-kdump.log | 239021 | `b1108aea36a227e2eb0111aa08f3971ff16822109d22416c1820ed92a70135ae` |
| traced-startup-evidence/trace-1-native.ktrace | 302581 | `2b920621992290cd218c456f1c5a92cc62e3ac3bba592fd6d53a2fb6eac63c91` |
| traced-startup-evidence/trace-1-stderr.log | 561 | `dd9e4024a3aec32dfe45686487ede76be51927f5483289da2559e8bf21b2360d` |

| Portable check | Retained log SHA-256 |
|---|---|
| signature-bff6ed6a4578ea6030f156e534b7bb40209dce87 | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| signature-22ac9dd967f3d0cb1796b878dc4088c453afb8cf | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| signature-e7e4ed085171b9db128c096fc27fe6f31d34bfcb | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| DCO | `e70439a19d6945a0e222a268622e0b65806bcff7f706e7fe797dc3724ec76695` |
| make verify | `23402bfe4e7206c1ffa44ecb1ebf59f951b7ff354c9ae153e54d2729fb16eaad` |
| collector regressions | `0bd8bafdb1f4b8d181f3e2461aee803711a69ad6da75bb5047a32c11e17f40ba` |
| race | `fce780f65081875e6e60962e3135d921bdc0d0d1fcc19bfa2773c73f8df9400e` |
| collector fuzz | `d64094a02c24fb85d2a5c6e972dee20f8d3f347eec7dd4739a5b677735fb007d` |

## Original failed native attempt `10e87c5f-f226-43d6-b6ff-be7debf98bc5`

Executed source `22ac9dd967f3d0cb1796b878dc4088c453afb8cf`, tree `b30316d0b36cbfc4e6e2ff11e7579e6237716836`, base `6cdd7b5e05f5bd10a425184d8fdb2d6bd5bad8de`;
`2026-10-12T01:21:24.469822+00:00` through `2026-10-12T02:00:44.771090+00:00` UTC. The original overall report remains
`passed=false`: `native source/build capability failed (1); see traced-startup.log`. Driver error: `lstat /var/dns-lab-startup.PPAsHk3d/trace-on/native.ktrace: no such file or directory
trace raw byte bound
trace helper failed or cleanup/output unproven: exit=-1 reaped=true absent=true
lstat /var/dns-lab-startup.PPAsHk3d/trace-on/native.ktrace: no such file or directory
trace raw byte bound
lstat /var/dns-lab-startup.PPAsHk3d/trace-on/native.ktrace: no such file or directory
trace raw byte bound
trace helper failed or cleanup/output unproven: exit=-1 reaped=true absent=true
lstat /var/dns-lab-startup.PPAsHk3d/trace-on/native.ktrace: no such file or directory
trace raw byte bound
lstat /var/dns-lab-startup.PPAsHk3d/trace-on/native.ktrace: no such file or directory
trace raw byte bound
trace helper failed or cleanup/output unproven: exit=-1 reaped=true absent=true
lstat /var/dns-lab-startup.PPAsHk3d/trace-on/native.ktrace: no such file or directory
trace raw byte bound`.
Original report SHA-256 `f8b7041f2e1f90a7241065a4a1631d1aabbe4222665403a1e5853361f20a4d5c`.
Owned VM PID 45243 exited zero, teardown was verified and PID/group
absence was observed separately; source and baseline image were unchanged.
The later passing candidate is a fresh run, not a replacement of this failed report.

| Original failed artifact | Bytes | SHA-256 |
|---|---:|---|
| report.json | 15225 | `f8b7041f2e1f90a7241065a4a1631d1aabbe4222665403a1e5853361f20a4d5c` |
| teardown.json | 79 | `fc12bb7f2c8e6fce7adb1952b246c130a605d83e72630b812fa2de623b54dd86` |
| native.log | 2401 | `ca4efa7e412ef354d61a0872521ed5d40ce09e5776e025ea8a4d9cb1c584713e` |
| security.log | 9650 | `28a464d51d3e2cd0f49640fe62c00e972a820106df97baca8c3690d6d554877c` |
| traced-startup.log | 4970806 | `d15df0e74670e9d43625e2999390f705f26a18db7f59fa8baeb747880b4e87a9` |
| unbound-build | 5757305 | `525f8d737a77c2d97e1383dfbb8f709bef65ca716f98621464ded67008ca8506` |
| unbound-source | 5020124 | `97878c89074ee98a63fbd58d639581b94f1ca041c54e826e2fe90a804ceb6a0f` |
| unbound-source-input.tar | 217589760 | `3b590caab1ab8c35076a163c057cd6e2daa2bc70a71118e371ab946369b301a3` |
| traced-startup-evidence/Makefile | 138355 | `b575d16aa6728f9c5360b100be7b140d9222d9c1e3aaef55382205ea72747f8a` |
| traced-startup-evidence/authenticate.log | 79 | `cf723306c3900340d82bbcef61f6169d0abf28b09745d9c35c656af51488240d` |
| traced-startup-evidence/build-artifacts.tsv | 435 | `8f801eba7b254ad2492ac738fb2e7127f06a1ddf7b76a2e89b68cb5bbb919f92` |
| traced-startup-evidence/build-driver.log | 208 | `55b4d7b58b46efa32c4b48c5e0919dde50a614d4fc9020ac629985d74d602d65` |
| traced-startup-evidence/build-flags.log | 459 | `1160fa4d2e9af684abc15b6560c6a542c33bafb607994bb40d6f4c3bbd31fd09` |
| traced-startup-evidence/build-inputs.json | 654730 | `368b62809ae94afb10ac8d6d80dca2f180a6fdf1110fa3669791bc151ad867eb` |
| traced-startup-evidence/build-libraries.tsv | 956 | `94aecb1354d9d516c0dfd8037c91c61e6be421094199a6b49d057a9f4e73b095` |
| traced-startup-evidence/build-profile.tsv | 1785 | `f487891125ccd3e67cfb94b2fc5fff80c154eab21c8c7fa617c1f54d1d806cf3` |
| traced-startup-evidence/build.log | 69066 | `d81a100a686782b7891568168cac26b26ec9de533e8f591e42d50b1b4cb63156` |
| traced-startup-evidence/compiler.log | 105 | `3e1b0c72b1bd6d38130819611daa2586dd64b74789b4e3216d05344515e137f7` |
| traced-startup-evidence/config.h | 49826 | `3655e2cf38b6c679703b42c47f9d32283df927b9dccbdfecfbff74acdea77dad` |
| traced-startup-evidence/config.log | 365288 | `9a28ee7873fc3003eadcb931ddb8ab1329d339aed0d1f4f6eba00283ade2ec4a` |
| traced-startup-evidence/config.status | 64240 | `26dff8658f7c9338c975bd8865d416ef3332d368cac723657e9a2d9076497097` |
| traced-startup-evidence/diagnostic-Makefile | 138327 | `ff63b0dfe7b29e30da9c6da8c34d4ede4f92b5e58edd1a78c1eacea7c553ee00` |
| traced-startup-evidence/diagnostic-build-artifacts.tsv | 435 | `490039f6195f112cafef0346838d6b77ae6ab6092ae370d6e46f39021aac4782` |
| traced-startup-evidence/diagnostic-build-driver.log | 639 | `c622c904afa72b331de40fc200483506db3ffc2d9c6fe119b55af62cf83a67d9` |
| traced-startup-evidence/diagnostic-build-flags.log | 456 | `f4537b20eaf0ba99a71722dc953a16c6b1b8b2b24c310b7d092d283ba43df3a0` |
| traced-startup-evidence/diagnostic-build-inputs.json | 654730 | `368b62809ae94afb10ac8d6d80dca2f180a6fdf1110fa3669791bc151ad867eb` |
| traced-startup-evidence/diagnostic-build-libraries.tsv | 956 | `94aecb1354d9d516c0dfd8037c91c61e6be421094199a6b49d057a9f4e73b095` |
| traced-startup-evidence/diagnostic-build-profile.tsv | 1818 | `b369ee4b46ef29e85839c70073c850833e97f6a4225d61ca6feb05bce9316663` |
| traced-startup-evidence/diagnostic-build.log | 60957 | `d3aa53baab30d773ab5f45ea8bdc5f37cf8186c04c4c4fde0f042d156e0847ec` |
| traced-startup-evidence/diagnostic-compiler.log | 105 | `3e1b0c72b1bd6d38130819611daa2586dd64b74789b4e3216d05344515e137f7` |
| traced-startup-evidence/diagnostic-config.h | 49826 | `3655e2cf38b6c679703b42c47f9d32283df927b9dccbdfecfbff74acdea77dad` |
| traced-startup-evidence/diagnostic-config.log | 361771 | `a93cf47b7d746adc9918a9e589a70d49170c7d087ba2ce0294e445f7994ce867` |
| traced-startup-evidence/diagnostic-config.status | 64181 | `19ba06c48685e6391735258512efad611eede8e4a763e1aa0b815197395bcefd` |
| traced-startup-evidence/diagnostic-control-after.tsv | 435 | `8f801eba7b254ad2492ac738fb2e7127f06a1ddf7b76a2e89b68cb5bbb919f92` |
| traced-startup-evidence/diagnostic-header-limits.log | 27325 | `6e9b52a414759ae7ec7cb06e2d47cce01b8d0f0d5b12b0a5fb87deb60efb53f7` |
| traced-startup-evidence/diagnostic-libtool | 352070 | `51e5627a0e6b4ca4d83120169cc56b2e85759cf33ce776a542a943b17ac95159` |
| traced-startup-evidence/diagnostic-linker.log | 41 | `0c2636b6e7917e995c4ca8dadf6741ab7ee6bc6615bd4f183ce232ba6f22ac77` |
| traced-startup-evidence/diagnostic-patched-after.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| traced-startup-evidence/diagnostic-rebuilt-ldd.log | 1941 | `728535b7996028a5023a2eea9c0accfdf8640fd8513927d2c5d68fba540fb98a` |
| traced-startup-evidence/diagnostic-rebuilt-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| traced-startup-evidence/diagnostic-release-after.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| traced-startup-evidence/diagnostic-stock-ldd.log | 1713 | `d5d3f60dc5e5edd51d04e14b64e9ceca25ea22cf17142b1ed6457596a08b1cc3` |
| traced-startup-evidence/diagnostic-stock-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| traced-startup-evidence/diagnostic-tools-after.tsv | 1482 | `8b1ca2f9041031d6ee05e28c7302cc88276281ac56736d9bf03bd200bc92e409` |
| traced-startup-evidence/extract-patched.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| traced-startup-evidence/guard.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| traced-startup-evidence/libtool | 352070 | `51e5627a0e6b4ca4d83120169cc56b2e85759cf33ce776a542a943b17ac95159` |
| traced-startup-evidence/linker.log | 41 | `0c2636b6e7917e995c4ca8dadf6741ab7ee6bc6615bd4f183ce232ba6f22ac77` |
| traced-startup-evidence/patch-apply.log | 234692 | `a198cfbdef8be8a8499542512d9d403b8cf79b2721236114e77f61b439c0a081` |
| traced-startup-evidence/patch-check.log | 234692 | `a198cfbdef8be8a8499542512d9d403b8cf79b2721236114e77f61b439c0a081` |
| traced-startup-evidence/patched-after.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| traced-startup-evidence/patched.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| traced-startup-evidence/profile.tsv | 1066 | `eafad7deade47e43b17a7783ac9f039945c44b4a91bc5bd8453afa526199f571` |
| traced-startup-evidence/rebuilt-ldd.log | 1875 | `af2f699d2db72e179bdcff040ccbebbdb42fb069b6e277d9181eea35394234df` |
| traced-startup-evidence/rebuilt-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| traced-startup-evidence/release-after.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| traced-startup-evidence/release.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| traced-startup-evidence/startup-control-after.tsv | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| traced-startup-evidence/startup-diagnostic-after.tsv | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| traced-startup-evidence/startup-driver.json | 1069736 | `4781c4aea5d1851551f3241f012b624f4c1ef351fda68f8db4a6ce939be81ff7` |
| traced-startup-evidence/startup-patched-after.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| traced-startup-evidence/startup-release-after.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| traced-startup-evidence/startup-tools-after.tsv | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| traced-startup-evidence/startup-tools-before.tsv | 1968 | `56f1ca6dc6108836298db54c26511930e8ea3f20c6812443d877f88bae6decb6` |
| traced-startup-evidence/stock-ldd.log | 1713 | `93135d1cd6965cde377ef7eb5f58c193e25036a0550c9401a48132ced85c64d3` |
| traced-startup-evidence/stock-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| traced-startup-evidence/tamper-manifest.log | 39 | `d7e45910795e5b65eb709a9853675b47e207a9b82b7cebd5c49b61be7d11656e` |
| traced-startup-evidence/tamper-patch.log | 39 | `d7e45910795e5b65eb709a9853675b47e207a9b82b7cebd5c49b61be7d11656e` |
| traced-startup-evidence/targets.log | 36 | `12e6f5c0a7a87ee809df4622cbb7ff494841f7321c875841ea0e4ca2a651a9f2` |
| traced-startup-evidence/trace-0-kdump.log | 238722 | `2fbbbb16ae1f51689f625fb93a957b762ecd578a2a437eb37bf3b6988ae63222` |
| traced-startup-evidence/trace-0-native.ktrace | 302245 | `4d9b9ecf84ed47b11cc6289cf6417191bec87edbff825b6bd0d9d40b2f588ae7` |
| traced-startup-evidence/trace-0-stderr.log | 561 | `f4c8375d3588a355055bd14125a1043463c802356941d6c49c88cc09dab50bff` |
| traced-startup-evidence/trace-1-native.ktrace | 64 | `484a8236273d082566c2f59fde70d2f746d4dd5408e5a9d4ca504ebf07349830` |
| traced-startup-evidence/trace-1-stderr.log | 196 | `6b497c387a32aeb50f995310b42d5e4d748f32c43b0f69ed87faa3ff32671650` |

## Original failed native attempt `83945720-a83a-4908-85b0-2d7e5ada8cf0`

Executed source `e7e4ed085171b9db128c096fc27fe6f31d34bfcb`, tree `ca697052579cc7f57508561cc615933deb745574`, base `6cdd7b5e05f5bd10a425184d8fdb2d6bd5bad8de`;
`2026-10-12T00:29:52.408448+00:00` through `2026-10-12T01:16:43.836820+00:00` UTC. The original overall report remains
`passed=false`: `native source/build capability failed (1); see traced-startup.log`. Driver error: `stderr descriptor shape/inode/mode/routing disagreement
stderr descriptor shape/inode/mode/routing disagreement
stderr descriptor shape/inode/mode/routing disagreement`.
Original report SHA-256 `385aa8de504f8e31414ff37600638a98b3c507635aa153e723b77e45f89045c9`.
Owned VM PID 11836 exited zero, teardown was verified and PID/group
absence was observed separately; source and baseline image were unchanged.
The later passing candidate is a fresh run, not a replacement of this failed report.

| Original failed artifact | Bytes | SHA-256 |
|---|---:|---|
| report.json | 15225 | `385aa8de504f8e31414ff37600638a98b3c507635aa153e723b77e45f89045c9` |
| teardown.json | 79 | `85fac3dd96360991aaf9f1c7192c4df18aeaaffa90cc1af062d5a81cfe3f564d` |
| native.log | 2401 | `c94968fda39150517bec965925fb65b1f31293109195d64819ad1309cb6e5433` |
| security.log | 9592 | `898eb32b9b9fab383bd970b1a6a1703b2d00e8bb3379399e0be00b7aaef81f11` |
| traced-startup.log | 3920773 | `3615f68faa0a906a2fdf6c82a2405c1aa8a9359cc8b3d7883f24782215735aee` |
| unbound-build | 5753728 | `be1cce4d1a1ffb996080b914c0a4c57087137af212ab6d0f6f2b01ca65091938` |
| unbound-source | 5020124 | `31b1f6f5629fff172b7aa447841548370c98717f06a119aca6ee393e8b5fcaf0` |
| unbound-source-input.tar | 217579520 | `8b5a979f607c3561d809ed31aaaea2876b86d00e45eb9fe0fc5bda6e9c9d9558` |
| traced-startup-evidence/Makefile | 138355 | `8c2cdf828f072a8efbe039c48396aea0f7cd2bbe191c3aff61a0116b4a994c9a` |
| traced-startup-evidence/authenticate.log | 79 | `cf723306c3900340d82bbcef61f6169d0abf28b09745d9c35c656af51488240d` |
| traced-startup-evidence/build-artifacts.tsv | 435 | `d42bf4c993b7595dd6470f44bc8da27b36c6e89810db465ec4f6fd4755f5bb8a` |
| traced-startup-evidence/build-driver.log | 207 | `15aeb8b5bd9ca956ecf907cbc00c53eaac076ff3d573021ce806550719e979db` |
| traced-startup-evidence/build-flags.log | 459 | `4c96d4353db912f84216aa1fcea1df458447f417cb3c808aac51841f618c9d1d` |
| traced-startup-evidence/build-inputs.json | 654730 | `368b62809ae94afb10ac8d6d80dca2f180a6fdf1110fa3669791bc151ad867eb` |
| traced-startup-evidence/build-libraries.tsv | 956 | `55f801a36b8a7e03608efe2e39f268f75dd55704199a1e755a06fe668a23aad1` |
| traced-startup-evidence/build-profile.tsv | 1785 | `80f8cbcf3b3fcf194e70556e5d78f2aa33f63161a517f7ca0396431ca40bd43f` |
| traced-startup-evidence/build.log | 69066 | `0aa99734503851b0c7ec9598545a78696b52876d2a460f9a9c840b4b36f2d9bc` |
| traced-startup-evidence/compiler.log | 105 | `3e1b0c72b1bd6d38130819611daa2586dd64b74789b4e3216d05344515e137f7` |
| traced-startup-evidence/config.h | 49826 | `3655e2cf38b6c679703b42c47f9d32283df927b9dccbdfecfbff74acdea77dad` |
| traced-startup-evidence/config.log | 365288 | `2c54e75c45bf7887dea16635f0fd2ea23f82d6d2d48d669a9ca9c2fdd6392d7d` |
| traced-startup-evidence/config.status | 64240 | `395ae36df3046581184c2d87c8923ef266352ac1ccc1dab2168a47f38575a86a` |
| traced-startup-evidence/diagnostic-Makefile | 138327 | `b3d396d16f56b4bb28325a8bf1374c798a5bb33136f7e88670953eefe4e55fc2` |
| traced-startup-evidence/diagnostic-build-artifacts.tsv | 435 | `dab4204aa077fc08f82f05b268b8bf463fb43280007b0b040ef19d9e218ba2a5` |
| traced-startup-evidence/diagnostic-build-driver.log | 636 | `2971489a1e86699c4cb5005bb8e55c1cec36b9e9a000f43fe35eb51e81753a60` |
| traced-startup-evidence/diagnostic-build-flags.log | 456 | `526a9e157013e9213a178fa5758f06b1a871d9930700b3c1989d71e17efc395f` |
| traced-startup-evidence/diagnostic-build-inputs.json | 654730 | `368b62809ae94afb10ac8d6d80dca2f180a6fdf1110fa3669791bc151ad867eb` |
| traced-startup-evidence/diagnostic-build-libraries.tsv | 956 | `55f801a36b8a7e03608efe2e39f268f75dd55704199a1e755a06fe668a23aad1` |
| traced-startup-evidence/diagnostic-build-profile.tsv | 1818 | `e1e72000c640bf2f4e96d35edca89c2c7bf4b42f93fbbb2b031d9e1ee26ca084` |
| traced-startup-evidence/diagnostic-build.log | 60957 | `0364c6a5d4c7040e404518670d8584296b866cd536b7aeb970968b0cdc74f3bf` |
| traced-startup-evidence/diagnostic-compiler.log | 105 | `3e1b0c72b1bd6d38130819611daa2586dd64b74789b4e3216d05344515e137f7` |
| traced-startup-evidence/diagnostic-config.h | 49826 | `3655e2cf38b6c679703b42c47f9d32283df927b9dccbdfecfbff74acdea77dad` |
| traced-startup-evidence/diagnostic-config.log | 361771 | `7e0264f385bf9951937a29c1aec04ce0234fbfde68c64a4947bc67b0ae7f027d` |
| traced-startup-evidence/diagnostic-config.status | 64181 | `698f7c30d5c1290057e5d6b738018d7b92eb697dec6a69a175c12154c77ff002` |
| traced-startup-evidence/diagnostic-control-after.tsv | 435 | `d42bf4c993b7595dd6470f44bc8da27b36c6e89810db465ec4f6fd4755f5bb8a` |
| traced-startup-evidence/diagnostic-header-limits.log | 27325 | `6e9b52a414759ae7ec7cb06e2d47cce01b8d0f0d5b12b0a5fb87deb60efb53f7` |
| traced-startup-evidence/diagnostic-libtool | 352070 | `51e5627a0e6b4ca4d83120169cc56b2e85759cf33ce776a542a943b17ac95159` |
| traced-startup-evidence/diagnostic-linker.log | 41 | `0c2636b6e7917e995c4ca8dadf6741ab7ee6bc6615bd4f183ce232ba6f22ac77` |
| traced-startup-evidence/diagnostic-patched-after.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| traced-startup-evidence/diagnostic-rebuilt-ldd.log | 1941 | `3544aec439b61ec67caa45c5b3ed56504747ccfeb114c681e6bd58fcf88ff012` |
| traced-startup-evidence/diagnostic-rebuilt-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| traced-startup-evidence/diagnostic-release-after.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| traced-startup-evidence/diagnostic-stock-ldd.log | 1713 | `ea1bbbee273b302f8f3edff148ebe424580772d0988ab7eb651a6c370b0c7758` |
| traced-startup-evidence/diagnostic-stock-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| traced-startup-evidence/diagnostic-tools-after.tsv | 1482 | `5300cae7b1e7be5648b27f38dd8d15df224b74a3d8c2320461123ffc4ce9e78b` |
| traced-startup-evidence/extract-patched.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| traced-startup-evidence/guard.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| traced-startup-evidence/libtool | 352070 | `51e5627a0e6b4ca4d83120169cc56b2e85759cf33ce776a542a943b17ac95159` |
| traced-startup-evidence/linker.log | 41 | `0c2636b6e7917e995c4ca8dadf6741ab7ee6bc6615bd4f183ce232ba6f22ac77` |
| traced-startup-evidence/patch-apply.log | 234692 | `a198cfbdef8be8a8499542512d9d403b8cf79b2721236114e77f61b439c0a081` |
| traced-startup-evidence/patch-check.log | 234692 | `a198cfbdef8be8a8499542512d9d403b8cf79b2721236114e77f61b439c0a081` |
| traced-startup-evidence/patched-after.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| traced-startup-evidence/patched.log | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| traced-startup-evidence/profile.tsv | 1066 | `633c67dcbceb71ff7e741a96798ef21263d3947cf026eb9407f2770ce0f4910d` |
| traced-startup-evidence/rebuilt-ldd.log | 1875 | `26f3d50c54a5e2fd9ae65255e8fdc5d7c5a75425e716e915b0fb6c1875b5aaf4` |
| traced-startup-evidence/rebuilt-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| traced-startup-evidence/release-after.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| traced-startup-evidence/release.log | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| traced-startup-evidence/startup-control-after.tsv | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| traced-startup-evidence/startup-diagnostic-after.tsv | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| traced-startup-evidence/startup-driver.json | 19707 | `9a31373b0cb8e2faea11435ec25dac364fefbe50f213e9ad09589d9713133d7f` |
| traced-startup-evidence/startup-patched-after.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| traced-startup-evidence/startup-release-after.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| traced-startup-evidence/startup-tools-after.tsv | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| traced-startup-evidence/startup-tools-before.tsv | 1968 | `c963eb7728a7edc7f923ae242b72f6ab6c3426cba332e0230e642ee098e58e5a` |
| traced-startup-evidence/stock-ldd.log | 1713 | `7c61d389e9f568391421000fe4d6428fc473877200e84c1cda4367fa4ac8cb0c` |
| traced-startup-evidence/stock-version.log | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| traced-startup-evidence/tamper-manifest.log | 39 | `d7e45910795e5b65eb709a9853675b47e207a9b82b7cebd5c49b61be7d11656e` |
| traced-startup-evidence/tamper-patch.log | 39 | `d7e45910795e5b65eb709a9853675b47e207a9b82b7cebd5c49b61be7d11656e` |
| traced-startup-evidence/targets.log | 36 | `12e6f5c0a7a87ee809df4622cbb7ff494841f7321c875841ea0e4ca2a651a9f2` |
| traced-startup-evidence/trace-0-native.ktrace | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| traced-startup-evidence/trace-0-stderr.log | 193 | `640912379ff7f1828fc6fea0a24e9335040887fa825f4caf48f66f34a142499e` |

Native injected interruption/small-guard runs and complete post-start resource
limits remain #55; these passing no-query traces do not close CONTROL-03 as a whole.
Zero USER is not successful resolver emission coverage. Packet/serving/capability,
historical EOF/25/460 SERVFAIL, recovery/backend selection, production confinement,
load/soak and explicit personal-use stability acceptance remain open. Previous
untraced fstat and all earlier failed/skipped reports remain unchanged.
