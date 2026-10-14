# Native bootstrap integration review and portable correction

Outcome [#175](https://github.com/gonz0w/nomvium/issues/175), under #55/#22.
The [complete integration packet](../milestones/M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md)
reviews the missing fixed entries, source/installed trust chain, root/child credential
separation, exact caller capsule, conservative shared clock/deadline/v2 history,
initial pre-C research trust boundary and native qualification/counter/Test Design.
It includes one host source review and the existing portable ledger correction.
None of its proposed privileged native entry/observer/transport changes is implemented.

## Concrete implemented correction

The [coordinator](../../tools/unbound-build/bootstrap_admission.go) now reserves and
validates minimum logical jobs separately from minimum controlled processes.
Seven Go self-children are 7/7; three C fixture jobs are 3/6; a provisional compiler
is 1/1; a full C compiler job is 1/2. Both inventories retain the reviewed 32/64 bounds.
The synthetic complete model now records 14 primary jobs and 19 processes. The old
source/receipt's 19/19 model remains historical; it is not silently rebound.

[Regression tests](../../tools/unbound-build/bootstrap_admission_test.go) show that
honest one-job/two-process compiler receipts pass, missing controlled processes
fail, and remaining job/process reservations are checked independently before work.
No runtime caller exists. These are portable policy facts, not native observations.

## Host release-source review

[Tool](../../tools/review-bootstrap-sources.py) and
[tests](../../tools/tests/test_bootstrap_source_review.py) share this review batch.
Frozen public archive lengths/digests and fixed selected members are checked before
and after streaming, with original held content/metadata/route revalidation.
Selected links/special/sparse/duplicate/alias/oversized/missing members, malformed
paths, archive/body/trailer corruption, mutation and clock/budget exhaustion fail.
No archive is extracted or executed, no base file/daemon/VM is changed and no
installed verification key is used. The report explicitly declines native authority.

Tests include a deterministic 256-case mutated tar corpus inside 128 KiB expanded/
32-member limits, as well as actual inode/path replacement and same-inode content
mutation. The CLI has no configurable pin or selection. Host audit limits do not
extend the native 120/188/1080/1800-second or export/job/process budgets.

Repeat the host review using the matching archived public files:

```sh
.tools/venv/bin/python3 tools/review-bootstrap-sources.py \
    /Users/cam/DNS/.tools/openbsd-unbound-source/src.tar.gz \
    .tools/bootstrap-source-review/sys.tar.gz
```

Archive content pins come from the reviewed root release manifest, with complete
native installed-key/base/patch/kernel/include/tool authentication still required
by the packet. Hashes and lengths alone do not authenticate a running guest.
The native compiler and C/Go owner/source/ABI/profile/FD/thread/credential/queue/
containment/clock/permit/replay/constructor qualification remains unrun and open.

## Exact host release-source receipt

The source review checked the original public release archives without extraction
or execution, rehashed their held contents and checked routes/metadata unchanged.
Both reports keep installed_native_authenticated=false and native_executed=false.
Archive/member observations:

| Family | Archive bytes/SHA256 | Members/expanded bytes/selected bytes |
| --- | --- | --- |
| userland | 204451355 / `fb305c553059b48e8ee64539f392b783cb38a67865823f6f6a94f3b220a1268b` | 112884 / 1063101440 / 47823 |
| kernel | 68411189 / `c9ef294021ef7aafd5f18ffe8ebfed63394e5a86d65d7436d6db78551f9d57f1` | 15149 / 670807040 / 309085 |

| Fixed selected source | Bytes | SHA256 |
| --- | --- | --- |
| `gnu/usr.bin/clang/clang/Makefile` | 1153 | `552e9b8a31d20d933f62930b58677f5b409c04593b088754e93c5e08ccac89e0` |
| `gnu/usr.bin/clang/lld/Makefile` | 585 | `57726fc83741d963bec8fa7e5bd5d64333b0723ba05a020be767fa58af8e71aa` |
| `include/sha2.h` | 7406 | `533cc52fd2f35af94a46e80cbae6bc887c7e88e3eef5d11396d382f3da29306e` |
| `lib/libc/hash/Makefile.inc` | 1353 | `75416157c06bf11b2e784333ba612cda9625e8bf66c459afc866ed896040ac80` |
| `lib/libc/hash/SHA256Init.3` | 9686 | `3fb7bddbe3200085fa3d89a172554dc0969b27b5b42897a903f7177e1510ddeb` |
| `lib/libc/hash/sha2.c` | 27640 | `1df139d758a1d36308ed7f944890e73ad406612e5fa3ca6681a8148e9c344df1` |
| `sys/kern/kern_event.c` | 57948 | `a85bb3995679390f4ed59ee623be9972cee32f5c44c975a57a49f13c28859ffa` |
| `sys/kern/kern_exec.c` | 25960 | `be8bf078dfc2affe00d8c34fb491859ce7c0a88048afdbad535d807af5860f49` |
| `sys/kern/kern_exit.c` | 23280 | `f1df417212075f2c3fd873bc63ffc1463ee93726ba2e0462f07d2b23083819e3` |
| `sys/kern/kern_prot.c` | 27823 | `9d856e6aad814452481db44123acb597865befcc95aa3fd686996b8fec3389b1` |
| `sys/kern/kern_sysctl.c` | 72634 | `fe9fc1849806cdba8cef53e6dd1d11789edd0dd0892de0a94414f6b74ca8df11` |
| `sys/sys/event.h` | 12907 | `0bcea5f4c0e52ae2b761d6842c742dcdd8be25d4e5f330d8e8e95f4a5351eab1` |
| `sys/sys/proc.h` | 25621 | `0d6de30b2e871cad48aff057d189ed9a50b9f86992d443b3792dbf2ffec1d272` |
| `sys/sys/siginfo.h` | 6399 | `da560e3eea16c8efbce631b19824865ec358c31b87c1f620b06c05652e133f19` |
| `sys/sys/sysctl.h` | 41206 | `f7b6e6f36cf847837cd415a6b7ac8a241cc53eb4dfd0ec5620dde6fa6783fbe2` |
| `sys/sys/types.h` | 7629 | `4c8207f20baf3e965be7dde3ba7e4334fb649667617790fb45181c7de6d901c7` |
| `sys/sys/ucred.h` | 3149 | `5919e6a6afe5f50fd414e7d3830ef8986e098454c90fc61dc5e7ec85858afa5b` |
| `sys/sys/wait.h` | 4529 | `51aa03831684df5e1f7ab7f72c7bf5f11b996c8ba5e84f4a835e4c8482eb0240` |

Source-review report SHA256: `b68c67816c6373b8055def024da819a88c9d37077a785866bb5b11d6603cbec7`.
The report contains public source names/digests only, with no host account or
process inventory. Its source findings and native limitations are in the packet.

## Candidate-specific implementation/review receipt

Clean signed implementation/review `3bcd420170213eb30fe4c5ba042673b1c70f4f8b`, tree `fc74205674248264ccd0af150c74c21e27040cff`,
resolved main base `0f2d6bc0aea945ab60c85adf1d45084ebca62999`, exact PR title
`fix(lab): separate bootstrap jobs and define native integration`. Candidate checks ran
`2026-10-14T19:01:43.455141+00:00`–`2026-10-14T19:03:43.526873+00:00` UTC on `Darwin 27.0.0 arm64`,
using `go version go1.27.1 darwin/arm64`. Native C was not compiled, no OpenBSD VM/entry was started,
and all proposed native wire/image/profile/credential changes remain unimplemented.

Independent contributor SSH signature and author DCO checks passed. Clean
`make verify` passed repository/license/links/pins, ShellCheck, Gitleaks, 318 Python
tests including 13 source-review tests and the 256-case bounded mutated tar corpus,
Go fmt/vet/tests and configured OpenBSD Go builds. Focused related C-owner/
completion/bootstrap/stopped-child suite passed 500 entries (110 admission entries),
no failures or skips. Related race and 15-second/two-worker FuzzCOwnerHistory passed.
The public release-source audit reproduced its fixed selected hashes and explicit
native-authentication/execution=false report. OpenBSD/amd64 CGO-disabled test
cross-build SHA256 `acf92052f308ef96e9144cb63c41d072a85d9ee250ac6dcb99598dbe5f53c82b` establishes buildability only.

| Implementation/review input | SHA256 |
| --- | --- |
| `tools/review-bootstrap-sources.py` | `33cff09ea929a6c781363fe3ce2bb80ff859d196f5537d8d669adf59ad81fd62` |
| `tools/tests/test_bootstrap_source_review.py` | `346dd88320d91100011dca0bead60a808841ce9375582d94c825ecb87bbbd1e5` |
| `tools/unbound-build/bootstrap_admission.go` | `c1b023f14deaaa4a408dc09462ff53967169e30a4cfae6e9647d34828d051a39` |
| `tools/unbound-build/bootstrap_admission_test.go` | `6ee84e11773103354d7975796cbb61f4ebcd352d0db322dcb3eed16fe2f4059b` |

| Candidate log | SHA256 |
| --- | --- |
| `signature-3bcd420170213eb30fe4c5ba042673b1c70f4f8b` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `dco` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `verify` | `2ae549689ba29e21e3df6c1bf6ede08ec0f55e2b29dd890a8bcf7cf09c8912a7` |
| `focused` | `80918f1d37eb002263224ba5ab69443d7cf8055746e61da38c3a72c9cc2f1a6d` |
| `race` | `47b3e4af62d8e9aa6c9af73c211b5e2342dc2ee87e4af1c43a8df72a63fda4e6` |
| `fuzz` | `ca2e46bb2147f771d38d77b67a6530cb77044d28e210e0537572ff31d565a4b2` |
| `public-source-review` | `b68c67816c6373b8055def024da819a88c9d37077a785866bb5b11d6603cbec7` |
| `openbsd-test-build` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |

Original working1 retains the new process-floor regression: splitting the primary
job minimum initially left a missing compiler process accepted. Working2 added
independent reported-process validation and passed. Working3 source-review tests
passed; working4 added bounded mutated tar/body/trailer checks and passed; working5
race passed. All original logs remain distinct from the clean candidate above.
Earlier wrong optional-manpage/cache-path read errors remain in the tool transcript;
no native/source authentication success was claimed for those probes. The bounded
review ultimately selected the actual SHA256Init.3/build recipe and sys.tar.gz.

| Original working log | SHA256 |
| --- | --- |
| `integration-working1.log` | `efb79e3cae77bef2ac3aea25d8e9518a166a6e63689f37b7898c6586883716fb` |
| `integration-working2.log` | `ad987229c32f801510efc3c644fb4be31ad7c70fb069337a7dfd256bb522492e` |
| `integration-working3-python.log` | `a79a2ba83eaf4387cdc5eb8c66eea663f0ff4b5768a21f417d3cd1a968adfa92` |
| `integration-working4-python.log` | `b427f9333f7edae30869d4df10d69821e3556d057545557bd28254278890c446` |
| `integration-working5-race.log` | `57abf64c3fbb219d0ea89dd0e92d273ff101ddb1a5e3c7f1fc8248339875322e` |

A receipt-only descendant must retain all four implementation/test hashes above,
check every contributor signature/DCO and run clean make verify on the exact final
head/base/title. The separate native packet remains a proposed contract requiring
maintainer review before its privileged entry/registry/transport implementation.
Only this scoped integration review and portable correction can complete on merge;
#55/#22/#53, native bootstrap and constructor/eight-arm/stability remain open.
Original failed/skipped native and PR174 model receipts are not rewritten.
