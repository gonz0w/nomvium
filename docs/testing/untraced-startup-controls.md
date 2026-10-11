# Untraced no-query startup controls

Scoped research: [#115](https://github.com/gonz0w/nomvium/issues/115), parent
[#55](https://github.com/gonz0w/nomvium/issues/55). Requirements: CONTROL-01,
untraced CONTROL-02 / PROBE-07, normal bounded cleanup from CONTROL-03 / PROBE-08 /
M1-09. The [merged build/control Test Design](../milestones/M1/NATIVE-BUILD-CONTROL-TDD.md)
and [probe EDD](../milestones/M1/UDP-PROBE-EDD.md) remain authoritative.
This fixture starts development-only foreground resolvers in a disposable guest.
It never installs a service or changes a live network.

## Execution contract

`tools/dns-lab.py --untraced-startup` independently repeats stock cases,
installed-key authentication/tamper rejection, full release reconstruction and
both matched five-executable builds. The cumulative callback patch, C emitter,
default hooks, wrapper and compiler flags remain unchanged. Full source/build/
stock/tool receipts are checked again after execution. Build-only
`--diagnostic-build` retains its original compilation-only behavior.

The native Go builder's `--startup` entry point admits only root-owned fixed
private lab/startup namespaces and the existing exact original/candidate identities.
It serially runs stock, unchanged, diagnostic absent/off/on and present-empty/ON/
invalid arms. All diagnostic modes use one executable hash. Each child gets a
scrubbed environment: fixed PATH/locale plus only the explicitly selected probe
mode. Unset and present-empty remain distinct.

One fixed configuration binds UDP/TCP on IPv4/IPv6 loopback port 15359, uses one
thread and `_unbound`, disables remote control, syslog, daemonization and pidfiles,
and refuses the root namespace to prevent recursion. It has no automatic anchor
configuration. Readiness uses startup stderr plus owned process and `fstat`
observations, never a DNS query or management request. Native observed IDs/groups,
session, argv, tracing/confinement flags, pledge and four listeners must match.
The direct-launch profile has no chroot/pledge; production confinement stays open.

The driver explicitly sets inherited soft/hard FD limits to 6144; this avoids Go's
automatic exec restoration of an earlier soft limit. It records the parent's actual
limits and each daemon's `ps` soft-memory-limit observation. These establish no
post-start FD-limit value or complete resource profile. See the
[OpenBSD ps keyword definitions](https://man.openbsd.org/OpenBSD-7.9/ps.1).

Valid children receive SIGTERM only after observed startup, while still unreaped.
The driver retains PID/session ownership until all signaling is complete, polls
terminal state, sends final group cleanup before Wait, and then observes PID/group
absence without further signals. A terminal-only group-signal EPERM may be admitted
only after witnessed terminal state, completed Wait and independent PID/group
absence; its actual errno remains recorded. Every other signal error, unknown reap,
remaining group, guard or deadline fails. Wait/reap and absence observations are
bounded separately; uncertainty never becomes a successful cleanup claim.

Startup/shutdown policy budgets are ten seconds each; metadata commands have a
one-second deadline and 64-KiB output bound. Complete stderr is captured on FD 2,
must be strictly smaller than 2 MiB, and is preserved in the JSON receipt even on
failure. Native outer file limits/watchdog and the existing 128-MiB transport bound
remain active. A failed capture/encoding/export fails. Daemon, startup, source,
object/input paths and the outer guest must have independent cleanup receipts.

Stock/unchanged arms require orderly zero exit and no research summary. Valid
diagnostic arms require one canonical expected-mode zero summary using the
[portable checker](startup-summary-checker.md), after service-stop diagnostics.
Invalid values require exit 1 and the existing PID-bound fixed fatal diagnostic,
with no startup or summary. Exact authenticated source places validation before
`run_daemon`; untraced observations do not measure arbitrarily brief transient
listeners or independently authenticate a native summary write.

The host checker rejects missing/duplicate/skipped arms, untyped counters/booleans,
mode or executable swaps, configuration/source/tool drift, ownership/listener/
confinement mismatches, partial/duplicate/active/faulted/misordered summaries and
unproven process/path cleanup. It preserves full original build/source checks.

## Remaining gates

The two traced arms, raw-trace/decoder/stderr-write authentication, native forced
interruption and small-guard failure runs remain #55. Portable supervisor guard/
deadline regressions do not satisfy those native failures. Actual probe emissions,
packet/client coverage, diagnostic serving/capability matrix (#56/#57), historical
failure cause, backend adoption, recovery/load/soak, M1 and personal-use acceptance
remain open. Preserve historical EOF/25/460 SERVFAIL and all prior failed/skipped
receipts. No production source patch, installer, new runtime dependency or live
cutover is adopted.

## Failed initial native receipt

Run `73315397-228e-4347-ac11-15340d916d7d` executed signed clean source `0711be24f560155ea1acfb54f91a6a3f528f3722`,
tree `4a1c57eff5442b7a6a189b4dcd793f9935622b1c`, from `2026-10-11T21:59:27.811165+00:00` to `2026-10-11T22:38:31.813700+00:00`.
It remained failed: the first stock arm rejected the real native `fstat` row layout,
which attaches the socket marker to the FD token. Earlier portable fixtures
incorrectly separated that marker. Both original private-build result markers
were present, but no startup-control or broader acceptance was supplied. The
partial stock snapshot and complete stderr remain in the original driver receipt.

The failed child was reaped and its PID/group independently absent; daemon/outer
startup/source/object/input paths were removed. Verified VM teardown returned zero
and independent host PID/group absence passed for PID 2880. Host
source and base image remained unchanged. This report was never rewritten or
promoted to a passing result. The correction models the observed native layout,
requires distinct descriptors and matching socket kind/family, and rejects the old
fixture format. The passing run below independently repeats both fresh builds
and all eight controls; none of the failed arm is borrowed as acceptance.

| Original failed artifact | Bytes | SHA-256 |
| --- | --- | --- |
| `report.json` | 14897 | `a7b08b9bac88090ea8e860d7c654a1cf86360461031433d93325ad3c9fc589c3` |
| `teardown.json` | 78 | `04ca587ed875249402392d952a2edef83588fb55e0423186abdf9f2c5df990de` |
| `untraced-startup.log` | 3904659 | `35dbd16c1f3ed95ca121da60e76c932329112ab4344534a19cad55544cbaf14b` |
| `native.log` | 2401 | `4f827c545655228fb6ef43209880b14b23cadea4c55f79d5f8862bc5e1a32188` |
| `security.log` | 9584 | `78e6462f5fce3b92c25686a6b1d06348c4b7987e954768ba58c09ff795263237` |
| `untraced-startup-evidence/startup-driver.json` | 3844 | `da5d852999b92a2360024a6de00ce1027f9d35156f599ba9095dac3f810c6fce` |
| `untraced-startup-evidence/startup-tools-before.tsv` | 1716 | `a8f9eb4914eddc00837a6c210637f8da6466e700d25bd064a29de133e48ad161` |
| archived initial portable verification | 900 | `efb276ae7d389135120af0d5f9b041d7608ed717cb2e601f2b90c0543e45559e` |

## Candidate-specific evidence

Fresh disposable run `38655fcb-cfd4-457b-8665-5ba05f9cf2bc` executed clean signed implementation
`d5bb8f4179a82b557f0b156b0d65d59a306dbd1e`, tree `1810422d007db8a5b329b78c5975e7abfb506617`, based on
`7694b6e3ab56d3aded6ebbc7e7a0ecdc1b772f60`. It began `2026-10-11T22:42:30.099636+00:00` and finished `2026-10-11T23:22:12.514171+00:00`.
Command: `.tools/venv/bin/python3 tools/dns-lab.py --untraced-startup`.
Later documentation preserves every recorded execution input byte-for-byte.

Clean `make verify` passed with 289 Python regressions, Go tests/vet, ShellCheck,
repository/document/license/secret checks and OpenBSD cross-builds. All five focused
startup behavioral regressions and race checks for the native builder and UDP record
package passed. The bounded startup-observation fuzz ran for 30 seconds with two
workers, 2,645,712 executions and no failure (65,536-byte total input cap). Signed
Conventional Commit history and author DCO were verified separately. These portable
checks and cross-builds do not establish native runtime acceptance.

Earlier working regressions exposed Darwin's terminal-only group-signal EPERM and
an incorrect positive report-fixture executable identity. Both were corrected before
freezing this candidate; their original failed logs remain ignored. The passing
portable cleanup regression independently observes leader/group absence and kills
an unexpected descendant before leader reaping. Its deadline/guard cases remain
portable failure coverage only.

The offline patched OpenBSD 7.9 AMD64 guest used two CPUs, 2 GiB RAM and TCG.
Installed-key authentication, tampered-signature rejection, full release/source
reconstruction and official source patch 023 checks passed. All 11 stock protocol
and 16 stock security cases passed independently. Both fresh builds completed five
executables each using the unchanged BSD wrapper, shipped configure, base clang/LLD
19.1.7 and `-O2 -pipe`. Original/candidate inventories, matched configuration, input
inventories, libraries, tool/helper and stock identities passed before and after
execution. The unchanged/diagnostic input inventories contained 4667/4667
entries. Native header limits remained KTR_USER_MAXLEN=2048 and KTR_USER_MAXIDLEN=20;
this establishes no actual resolver-emission coverage. All compiler diagnostics
remain in the retained logs; build hashes are not claimed reproducible.

The admitted diagnostic candidate contained 413 files / 9624821
bytes, content SHA-256 `21b9da8163bfb88e9c45d553727b9863b83adea05bf24f8e5276073cc51041b2`,
mode SHA-256 `86ca781737925af899ad530cc724c31d6a932097623ea3715f5e730a5650c0b7`.
Full original/candidate identities remained unchanged around execution.

The startup driver parent was PID 83004, with `_unbound` UID/GID 53/53.
All five valid arms observed matching real/effective/saved IDs and supplementary
group, PGID equal to their owned PID, exact executable/configuration argv, zero
tracing and no chroot/pledge. Each had exactly four owned IPv4/IPv6 TCP/UDP loopback
listeners at port 15359. No readiness query or corpus traffic was sent. The driver's
explicit inherited soft/hard FD limits were 6144/6144; the five native `ps`
soft-memory observations matched `1971564`. Post-start FD limits and the complete
resource profile remain unqualified.

| Arm | PID | Probe environment | Exit | Final group-signal errno | Result |
| --- | --- | --- | --- | --- | --- |
| stock | 21394 | absent | 0 | 0 | orderly zero; no summary |
| unchanged | 36350 | absent | 0 | 0 | orderly zero; no summary |
| default | 85418 | absent | 0 | 0 | canonical zero summary, mode 1 |
| off | 36203 | `off` | 0 | 0 | canonical zero summary, mode 1 |
| on | 39758 | `on` | 0 | 0 | canonical zero summary, mode 2 |
| empty | 78678 | present empty | 1 | 0 | fixed fatal diagnostic; no startup/summary |
| case | 51057 | `ON` | 1 | 0 | fixed fatal diagnostic; no startup/summary |
| invalid | 77547 | `invalid` | 1 | 0 | fixed fatal diagnostic; no startup/summary |

All eight children were reaped and their PID/groups independently absent. Valid
arms received SIGTERM only while owned and unreaped; invalid arms rejected with
exit 1 before observed startup. The three diagnostic valid arms shared exactly one
executable hash and retained complete post-stop zero summaries; stock/unchanged
arms had none. Source validation-before-run order and the fixed invalid diagnostic
support early rejection; the untraced fixture cannot measure every transient
listener or authenticate a native summary write.

Daemon and outer startup namespaces, authenticated input/source/candidate/object
paths were removed and independently observed absent. Host source and base image
stayed unchanged. Verified guest teardown returned zero; an independent host
PID/group absence check passed for PID 32355. No production service was installed,
no broader gate was accepted and no failed/skipped historical receipt was replaced.

| Binary | Unchanged bytes / SHA-256 | Diagnostic bytes / SHA-256 |
| --- | --- | --- |
| `unbound` | 1432616 / `05f6efd37a11ee93355c38643ea59e3b25e2e117dfd2aa3c412dd255697b10a3` | 1457120 / `f894a1bc7441f7262f23dacd61f1fa21e24977754fc968519caf86e7d1258f90` |
| `unbound-checkconf` | 1269216 / `2cf6ae1c2d42bf64a69c5e186f1d722d6653e826a5e2c09f0737b7827b5e2389` | 1293880 / `4dc8844497a79d03b69f369e66cbb1b7085adc03d479b304f48b6dc80a99fd4f` |
| `unbound-control` | 1273840 / `e455f1e60de7aa9e9d96b3d68928efe938ea353f644538cb0cc9d24cf99e1bd3` | 1298312 / `6ead42a78de7845db6bdb087d99c812d775b79ad0441931cf20cac78803055c4` |
| `unbound-host` | 1295472 / `4dd97cbc3429b0a648d5466ee71f1a966a10bfd01e14ee23a5ea3470482ba124` | 1320040 / `97fdb797fc7e5df71c8def89052ade0f5dd81b957eff037fcf925ff528e8708b` |
| `unbound-anchor` | 1324432 / `571f8b9374cbc3f7a956fd2bd8e07f73eb6db8becfd54bb45d24ad4820da2e47` | 1348968 / `f2d9fcd936ce608ab35a9f147ebb0aa9aceaac58c647193984ba8ccd87519e8e` |

| Startup executable | SHA-256 |
| --- | --- |
| `/usr/sbin/unbound` | `aa6b6f8b15dbbeda0cbe51c4b2d40d35bd194a49ea6d78c6ad510148c8f7cd68` |
| `/usr/sbin/unbound-checkconf` | `b6841d2b0423df0368d3d7edcd4da1f21ab7e1fa7faa62a0e80d8605da9a45b2` |
| `/usr/sbin/unbound-control` | `5bc435153b1e6f02d5d3a1e524d659072ab6eb0f0378d59155608094ac6d4e79` |
| `/var/dns-lab-source.4sF6oeCz/diagnostic-objects/unbound` | `f894a1bc7441f7262f23dacd61f1fa21e24977754fc968519caf86e7d1258f90` |
| `/var/dns-lab-source.4sF6oeCz/diagnostic-objects/unbound-checkconf` | `4dc8844497a79d03b69f369e66cbb1b7085adc03d479b304f48b6dc80a99fd4f` |
| `/var/dns-lab-source.4sF6oeCz/diagnostic-objects/unbound-control` | `6ead42a78de7845db6bdb087d99c812d775b79ad0441931cf20cac78803055c4` |
| `/var/dns-lab-source.4sF6oeCz/objects/unbound` | `05f6efd37a11ee93355c38643ea59e3b25e2e117dfd2aa3c412dd255697b10a3` |
| `/var/dns-lab-source.4sF6oeCz/objects/unbound-checkconf` | `2cf6ae1c2d42bf64a69c5e186f1d722d6653e826a5e2c09f0737b7827b5e2389` |
| `/var/dns-lab-source.4sF6oeCz/objects/unbound-control` | `e455f1e60de7aa9e9d96b3d68928efe938ea353f644538cb0cc9d24cf99e1bd3` |

Raw public research evidence remains in the ignored isolated worktree's run
directory. Generated fixture credentials remain ignored and are excluded below.
These original artifact hashes bind complete receipts, configuration, stderr and
native build/source/tool observations; no report was rewritten.

| Retained artifact | Bytes | SHA-256 |
| --- | --- | --- |
| `report.json` | 62066 | `1f5c1da10452c4e093e8c3bf76f022449d264e92f4ab86090b6292c07d672c85` |
| `teardown.json` | 79 | `aee6a03d91585e7148030357aca3a918a4b4659969383ce5558b50e963927ad7` |
| `native.log` | 2401 | `d1392e730aa97746070baf5be67b0ef36f775e8257e39b7d52edafaf0f38478d` |
| `security.log` | 9582 | `b9c8382cbe2b3888c78a65c9c46bf9409f6bc819dbec68197cb00bac8ded4ca4` |
| `untraced-startup.log` | 3919007 | `6c00b11a34335d1f0c0d805d38a781443acfe8f41ce9adfc0e20ca9b0ca7d950` |
| `unbound-build` | 5535050 | `0a745fff9e51fbe2a3f950a2a1c9d01b229d221ae77509eeccae204ed415aaa1` |
| `unbound-source` | 5020124 | `d969c0cc40b25ea37831dcfa88323ce7d3916ce635d38eb283a2c5bece41da38` |
| `unbound-source-input.tar` | 217364480 | `d6a09c68bf1d2749299714c16441e345581720d5b8613991aaf96adcce44a355` |
| `untraced-startup-evidence/Makefile` | 138355 | `b867cae9a09ae44502c02302201981fd519d453b3c4726e13ed4a5cf6f12bff4` |
| `untraced-startup-evidence/authenticate.log` | 79 | `cf723306c3900340d82bbcef61f6169d0abf28b09745d9c35c656af51488240d` |
| `untraced-startup-evidence/build-artifacts.tsv` | 435 | `295f841a780edb300b1257af5576f531d91d3d5ff13a493d4197126453eec270` |
| `untraced-startup-evidence/build-driver.log` | 208 | `85d319fac5b2f6fc8e8a31e92bbab0f59db4ee198f8bb62548cd08703783909c` |
| `untraced-startup-evidence/build-flags.log` | 459 | `813a436f1c52b0a51f28b4ef17270518293e74b86414ad4e27e17f8de6519b34` |
| `untraced-startup-evidence/build-inputs.json` | 654730 | `368b62809ae94afb10ac8d6d80dca2f180a6fdf1110fa3669791bc151ad867eb` |
| `untraced-startup-evidence/build-libraries.tsv` | 956 | `0a994a90d5ce8720ffcda93cb66b6c8403dfe306f97765eec4f405474bea5fd3` |
| `untraced-startup-evidence/build-profile.tsv` | 1785 | `56e090eea820793cfe96d17438391c7d728221f73efa5186a0656089a534d56e` |
| `untraced-startup-evidence/build.log` | 69066 | `921d97d3e96f4b839563d9a5a75bedd72325f6dc4d52734650f2f205d8f87435` |
| `untraced-startup-evidence/compiler.log` | 105 | `3e1b0c72b1bd6d38130819611daa2586dd64b74789b4e3216d05344515e137f7` |
| `untraced-startup-evidence/config.h` | 49826 | `3655e2cf38b6c679703b42c47f9d32283df927b9dccbdfecfbff74acdea77dad` |
| `untraced-startup-evidence/config.log` | 365288 | `b51e7673eb8ff5a2008872a4ec791bbeb63d120a7446a7c58162eb440c400be5` |
| `untraced-startup-evidence/config.status` | 64240 | `c8699c5aa8d3715f3fac730df2d973fc396541d71f3a73374a9a0de3d62aa392` |
| `untraced-startup-evidence/diagnostic-Makefile` | 138327 | `2d19fe8334727be95bcb0bdfc6a4e39bd1c7e84730bf5c94f92f2828f4b083e2` |
| `untraced-startup-evidence/diagnostic-build-artifacts.tsv` | 435 | `e86b1e090fc72dc92d88f76f380d71c72e4204bbe9824466cf62a7049ac38b2a` |
| `untraced-startup-evidence/diagnostic-build-driver.log` | 637 | `5910be29d34726323690992359bbe6ac85a3f0fe02294108f5bc05090473aad3` |
| `untraced-startup-evidence/diagnostic-build-flags.log` | 456 | `1888e5a7c2c11a99dbc7b35ddbab564d992768fb1f0fb48363d19772a733e246` |
| `untraced-startup-evidence/diagnostic-build-inputs.json` | 654730 | `368b62809ae94afb10ac8d6d80dca2f180a6fdf1110fa3669791bc151ad867eb` |
| `untraced-startup-evidence/diagnostic-build-libraries.tsv` | 956 | `0a994a90d5ce8720ffcda93cb66b6c8403dfe306f97765eec4f405474bea5fd3` |
| `untraced-startup-evidence/diagnostic-build-profile.tsv` | 1818 | `6d583976ce3c23ea59abd10028abe3c64ee07cc4833ec6532ecdb942acc8fdd4` |
| `untraced-startup-evidence/diagnostic-build.log` | 60957 | `f5be418259e3e245331e47a8ccfcdea38ce189177fb0982ef22b8bcc9a863960` |
| `untraced-startup-evidence/diagnostic-compiler.log` | 105 | `3e1b0c72b1bd6d38130819611daa2586dd64b74789b4e3216d05344515e137f7` |
| `untraced-startup-evidence/diagnostic-config.h` | 49826 | `3655e2cf38b6c679703b42c47f9d32283df927b9dccbdfecfbff74acdea77dad` |
| `untraced-startup-evidence/diagnostic-config.log` | 361771 | `1f5396fd552a712b8b2ccb67c10937a65ede175be5ad3ff6b1d81e045d957bec` |
| `untraced-startup-evidence/diagnostic-config.status` | 64181 | `ad3055a15708387d4630602e4d850c0fbcbe43d726796c8b890389550fdd8ac5` |
| `untraced-startup-evidence/diagnostic-control-after.tsv` | 435 | `295f841a780edb300b1257af5576f531d91d3d5ff13a493d4197126453eec270` |
| `untraced-startup-evidence/diagnostic-header-limits.log` | 27325 | `6e9b52a414759ae7ec7cb06e2d47cce01b8d0f0d5b12b0a5fb87deb60efb53f7` |
| `untraced-startup-evidence/diagnostic-libtool` | 352070 | `51e5627a0e6b4ca4d83120169cc56b2e85759cf33ce776a542a943b17ac95159` |
| `untraced-startup-evidence/diagnostic-linker.log` | 41 | `0c2636b6e7917e995c4ca8dadf6741ab7ee6bc6615bd4f183ce232ba6f22ac77` |
| `untraced-startup-evidence/diagnostic-patched-after.log` | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| `untraced-startup-evidence/diagnostic-rebuilt-ldd.log` | 1941 | `eeeaa0d9254b9befa856ae635f78a74faed7ce7d9ccc5ece30d8cda0949009de` |
| `untraced-startup-evidence/diagnostic-rebuilt-version.log` | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| `untraced-startup-evidence/diagnostic-release-after.log` | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| `untraced-startup-evidence/diagnostic-stock-ldd.log` | 1713 | `90295d0e2187015ea3a7e1556b8ee22df74f533717daae19d9637510d4b55741` |
| `untraced-startup-evidence/diagnostic-stock-version.log` | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| `untraced-startup-evidence/diagnostic-tools-after.tsv` | 1482 | `d434e21009d01226bc47f43d91197d1a292890e0f85162d8575d7f7e9fc30aca` |
| `untraced-startup-evidence/extract-patched.log` | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| `untraced-startup-evidence/guard.log` | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `untraced-startup-evidence/libtool` | 352070 | `51e5627a0e6b4ca4d83120169cc56b2e85759cf33ce776a542a943b17ac95159` |
| `untraced-startup-evidence/linker.log` | 41 | `0c2636b6e7917e995c4ca8dadf6741ab7ee6bc6615bd4f183ce232ba6f22ac77` |
| `untraced-startup-evidence/patch-apply.log` | 234692 | `a198cfbdef8be8a8499542512d9d403b8cf79b2721236114e77f61b439c0a081` |
| `untraced-startup-evidence/patch-check.log` | 234692 | `a198cfbdef8be8a8499542512d9d403b8cf79b2721236114e77f61b439c0a081` |
| `untraced-startup-evidence/patched-after.log` | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| `untraced-startup-evidence/patched.log` | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| `untraced-startup-evidence/profile.tsv` | 1066 | `b9dbb2dcd2805c5978c54afd70478ac8c08a242ec6878a8169d05411372e24af` |
| `untraced-startup-evidence/rebuilt-ldd.log` | 1875 | `70acf791aa337d23437f3a3a0d2e624a039ea5d1125ab2e5da539f4f56b40565` |
| `untraced-startup-evidence/rebuilt-version.log` | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| `untraced-startup-evidence/release-after.log` | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| `untraced-startup-evidence/release.log` | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| `untraced-startup-evidence/startup-control-after.tsv` | 435 | `295f841a780edb300b1257af5576f531d91d3d5ff13a493d4197126453eec270` |
| `untraced-startup-evidence/startup-diagnostic-after.tsv` | 435 | `e86b1e090fc72dc92d88f76f380d71c72e4204bbe9824466cf62a7049ac38b2a` |
| `untraced-startup-evidence/startup-driver.json` | 14792 | `0798cd3bb15bc89cabdc541b97566b2a76f28f3dc028636e8713ff6dc209a372` |
| `untraced-startup-evidence/startup-patched-after.log` | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| `untraced-startup-evidence/startup-release-after.log` | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| `untraced-startup-evidence/startup-tools-after.tsv` | 1716 | `af0ec169fe365b47c7ec949825ee18a817b676b4b7a825aa76e860451f17d5b3` |
| `untraced-startup-evidence/startup-tools-before.tsv` | 1716 | `af0ec169fe365b47c7ec949825ee18a817b676b4b7a825aa76e860451f17d5b3` |
| `untraced-startup-evidence/stock-ldd.log` | 1713 | `0dffa6ba95a45c145216c73383ba7b1a6113899b2a6d119ac6854491ef1c06a8` |
| `untraced-startup-evidence/stock-version.log` | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| `untraced-startup-evidence/tamper-manifest.log` | 39 | `d7e45910795e5b65eb709a9853675b47e207a9b82b7cebd5c49b61be7d11656e` |
| `untraced-startup-evidence/tamper-patch.log` | 39 | `d7e45910795e5b65eb709a9853675b47e207a9b82b7cebd5c49b61be7d11656e` |
| `untraced-startup-evidence/targets.log` | 36 | `12e6f5c0a7a87ee809df4622cbb7ff494841f7321c875841ea0e4ca2a651a9f2` |

| Clean implementation check | Log SHA-256 |
| --- | --- |
| signature-d5bb8f4179a82b557f0b156b0d65d59a306dbd1e | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| signature-0711be24f560155ea1acfb54f91a6a3f528f3722 | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| DCO | `a70e65e078c115c1c17c997b27eaab8bf7e6065b54926a05eaac0c91ccd81186` |
| make verify | `e9dc4877a640986d6f6b837bafb70075926fe08c06332f5ceb9ec7cfc02bb7c5` |
| startup regressions | `53abeb00e3dee5d436d7d86d7472822d69e0de0f6f3a6b0fdc0eb0e1adae9637` |
| race | `1f2561168763d8d4fcf8ee9aaaaeba21115d3172275686477a8d8201508ebecd` |
| startup fuzz | `767abed92278cb4912b4f5e234e95058f0903bd530cc0a8615e4316a0a89b52c` |
