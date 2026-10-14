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
