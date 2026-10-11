# Native default-hook emitter evidence

Scope: [#89](https://github.com/gonz0w/nomvium/issues/89),
[Test Design](../milestones/M1/EMITTER-NATIVE-TDD.md), PROBE-07/PROBE-08 and M1-09
standalone component observations. [#55](https://github.com/gonz0w/nomvium/issues/55)
still owns Unbound placement and matched resolver controls.

## Exact execution

Fresh run `478b90d0-15bb-489b-a8b5-421a066a5e9d` executed clean signed candidate
`fe1ab6ee5c72394175ece244549339e780a1e98a`, tree
`da13c5ffdfd0628221ec94a041fa2559016cf5b2`, from base
`210ae01ff5e74497ba35b65896a99b1475659b48`. Native collection ran
2026-10-11 00:19:29–00:27:16 UTC (2026-10-10 locally). Command:

```sh
.tools/venv/bin/python3 tools/dns-lab.py --udp-emitter-cap
```

Clean candidate `make verify` passed: 194 Python tests, Go tests/vet,
ShellCheck, secret scanning, repository policy and OpenBSD cross-builds. The
trusted SSH signature and author DCO were verified separately. The native run
used the existing restricted QEMU TCG fixture, two CPUs and 2048 MiB RAM; guest
egress stayed disabled and bootstrap access was revoked. Installed-key checks
authenticated official OpenBSD 7.9 AMD64 patches 001–034 and verified a new
GENERIC.MP#16 boot. No community or product daemon patch was applied.

Guest base compiler: OpenBSD clang 19.1.7, amd64-unknown-openbsd7.9.
The fixed compilation used `-std=c99 -O2 -Wall -Wextra -Werror -Wl,-z,now`,
with no clock/trace shims and empty compiler/decoder diagnostics. Compiled ABI
limits were 2048 payload bytes and 20 label bytes, sufficient for `nv_udp`/128.
Compiler output/files were bounded separately from trace/decoded/transport caps.

## Observed controls

One unchanged private executable supplied five fresh direct children. Each driver
latched the environment before entering its owned chroot, dropped real/effective/
saved UID/GID to 604, cleared supplementary groups and pledged `stdio`. Native
ownership agreed before/after the batch; the traced arms reasserted the same pledge
successfully. These are driver observations, not Unbound confinement.

| Arm | PID / observed trace thread | Final core sequence / successful calls | Recorded USER payloads |
|---|---|---|---|
| Absent, untraced | 82631 / unavailable | 0 / 0 | 0; no trace artifact |
| Off, traced | 22345 / 107588 | 0 / 0 | 0; 10 native trace records |
| On, traced | 70224 / 555260 | 4 / 4 | 4; 30 native trace records |
| On, untraced | 79125 / unavailable | 4 / 4 | 0; no trace artifact |
| Off, untraced | 45220 / unavailable | 0 / 0 | 0; no trace artifact |

Unset environment latched off (core mode 1); on latched mode 2. Every summary had
zero clock/emission/identity/stack/cap faults and zero live tagged objects. The
synthetic callback executed once, returned -2 with errno ENOENT, destroyed its
original record storage and returned using a saved ticket after service retirement.
Probe calls preserved errno and bounded generation/context observations passed.

The enabled native trace independently joined four owned single-thread
CALL/USER/successful RET pairs to exact 128-byte records: service create, callback
entry, service end and saved callback return. Explicit field packing verified
IDs 1/2, sequence 1–4, fresh nondecreasing monotonic samples, case 1, FD -1,
return -2 and zero reserved bytes. Completed input/output syscalls independently
matched the batch handshake and post-cleanup typed summary. Separate inspection
also verified four successful native `clock_gettime(3, ...)` (CLOCK_MONOTONIC)
calls before enabled USER payloads, and none in the disabled trace. Disabled tracing
contained no utrace call or USER payload. Successful untraced calls did not count
as recorded coverage.

All five arms, final identities and native cleanup reported PASS (seven receipts).
The same guest separately passed 11 stock protocol and 16 stock security/failure
cases using stock Unbound 1.26.1 with validator/iterator. These stock results do
not qualify a diagnostic resolver executable.

## Provenance and teardown

| Input or executable | Unchanged before/after SHA-256 |
|---|---|
| Native driver source | `fe0fe84f7f273bfea8beb9277b2e8d3cdf336a533057c3f6297bb2efd4b5d275` |
| Existing emitter core header | `8aa79dda6c821ec3c8c34c049d4e734f7e44a657310eb6412c091aedcc94bb9e` |
| One private driver executable | `126c3c2480ea073ffe7d57b6a438d9d5cf440a7bf456768c19b762c4bec3dc9e` |
| Guest cc | `73dc85f4e36988e9478ab8fe2df0af486b9112400f94c35bdf4561d2153a40f8` |
| Guest ktrace | `363a4431d6e607195dc370dcfa80380c14f55f8442e4654305c3f3c311a6e6cd` |
| Guest kdump | `5500b6fe57ccc3f42d79d0681821882cffbf96c2fd9fe9acfc263d810a9372b5` |
| Stock Unbound | `aa6b6f8b15dbbeda0cbe51c4b2d40d35bd194a49ea6d78c6ad510148c8f7cd68` |

The stock checkconf/control identities also remained unchanged. Private-file trace
clearing returned flags to zero; raw bytes/hashes stayed unchanged through the final
control command and successful child reaping. Owned input/lab paths were removed.
The outer supervisor verified VM PID/group 17824 exited without escalation; separate
host `ps`/`pgrep` observations independently confirmed PID and group absence.
Every harness source input and the cached base image remained unchanged.

Original ignored artifacts remain under `.tools/dns-lab-runs/478b90d0-15bb-489b-a8b5-421a066a5e9d/`:

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| Original report.json | 14821 | `85c27c9e0d204ba7b621ec8b83b4eeeff6ce6cb154e29272c582e037e2995311` |
| emitter.log | 18226 | `fb8320d9c06de802bb6be96b7ad34c00a23909ba5a0dc4be8d487fd224d72849` |
| Enabled native.ktrace | 3165 | `55e637c58dd9cd52b8842e555103e13d67f42cf64e78352ac2e7bbe2723c4e78` |
| Enabled kdump.log | 3881 | `3b81944d9366ee754bfbd4c17fd9b8357f8991980a033dcbad104d0d96d29d4c` |
| Disabled native.ktrace | 941 | `e42d72b8bf02e65578c5bbeb3b3b8980600254025f429e81044672f658cb9434` |
| Disabled kdump.log | 811 | `902b728e59c5e037b879b91df90061453bd75e81c87f6e145ce7ab920ba9623d` |

No native failure or skip occurred in this new run. Existing earlier failed runs
remain unchanged. Synthetic host transfer/native/analysis failures are regressions,
not native fault-injection receipts. This evidence-only documentation descendant
does not rebind execution to its later commit; every native implementation input
must remain identical to the execution candidate.

The ignored supplemental `.tools/emitter-native-receipt.json` joins original
artifact hashes, input manifest, independent clock-call audit and independent
PID/group absence. SHA-256:
`19653cc0bd5a73f2b86d74135291fb09e802cf3ea6bff759acab65edd79ae4f9`.

## Limits and next work

Only the standalone core's real default hooks and this synthetic lifecycle are
qualified. No Unbound patch or diagnostic resolver was built/run. No resolver
startup/shutdown stderr summary, timer library return, reply lookup, worker header
conversion, packet correlation, matched DNS matrix or native collector interruption
was tested. Full compiler/header/library closure for matched resolver builds remains
with #55; this standalone receipt records compiled ABI limits and the listed inputs.
Portable fault tests remain separate from native success.

This passes neither complete PROBE-01–PROBE-08 nor M1 qualification. Historical
SERVFAIL/EOF findings, backend adoption, continuity/recovery/load/soak and personal
use remain unresolved. The next placement slice uses the owned-copy/source-build
gates against immutable pinned official sources and must retain fresh candidate
identities and every failure.
