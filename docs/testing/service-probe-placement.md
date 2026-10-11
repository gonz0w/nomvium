# Partial serviced-query probe placement

This implements [#91](https://github.com/gonz0w/nomvium/issues/91), a bounded
component of [#55](https://github.com/gonz0w/nomvium/issues/55), under the
[scoped Test Design](../milestones/M1/SERVICE-PROBE-TDD.md) and
[probe EDD](../milestones/M1/UDP-PROBE-EDD.md). It is the first actual source
patch, with portable evidence only. No diagnostic resolver was built or run.

## Reviewed artifacts

The [exact partial patch](../../tools/research-patch/fixtures/udp-service.patch)
changes precisely six pinned OpenBSD 7.9 plus official patch 023 files. Its
SHA-256 is `01ef99d22bf8480390f6305e662c428aa4150697cb6c89359860f4a1e62ea994`.
The [manifest](../../tools/research-patch/fixtures/udp-service.json) records every
pre/post digest. The [compiled-in plan](../../tools/research-patch/service.go)
supplies independent identities to the exact checker; caller-supplied JSON never
defines trust. All returned plan/patch storage is independent. The development
[generator](../../tools/native/udp-service-patch.py) rejects any preimage mismatch
before writing review artifacts; `--check` writes nothing.

The embedded core is derived from the already qualified header SHA-256
`8aa79dda6c821ec3c8c34c049d4e734f7e44a657310eb6412c091aedcc94bb9e`.
Its value types move into `netevent.h`; the remaining core embeds in `netevent.c`.
Only the two unused future arm/attempt helpers gain the base compiler's `unused`
attribute. Portable tests compare these transformations and the exact
[research wrapper fragment](../../tools/native/udp-service-probe.c) with the
actual patch additions. No native build rules or function-pointer whitelist change.
The narrowly scoped Git whitespace attribute preserves existing upstream context
tabs/trailing spaces; added source lines retain the normal whitespace checks in
the patch regression. No source context is normalized or silently changed.

Serviced-query metadata follows the existing first tree node, preserving all
node-to-service casts. It is zeroed before fallible allocations and tagged after
timer allocation, before the initial arm. The shared destructor retires the
identity after timer cleanup and before `free`, including shutdown tree traversal
and unsent-query cancellation. Callback return probes use only copied tickets;
the original whitelisted callback is invoked once with its return ignored as
before. Worker probes precede the original mesh branches.

Normal startup latches `NOMVIUM_UDP_PROBE` once before `run_daemon`: absent/`off`
disable it, `on` enables it, malformed values reject startup. Informational exits
precede the latch. After complete daemon cleanup/deletion, main attempts one
bounded stderr write. The private line is:

```text
NV_UDP_SUMMARY 1 MODE SEQUENCE SUCCESSFUL CLOCK EMISSION IDENTITY STACK CAP LIVE
```

Numbers are unsigned decimal, separated by one space and terminated by one LF.
MODE is 1 off or 2 on; counters retain the core's meanings. The line contains no
names, addresses or operator data and fits 256 bytes even at numeric maxima.
Short/failed/interrupted writes return failure without retry; main retains its
original exit status. Missing/incomplete summary cannot be admitted as evidence.
This slice supplies no summary authentication/collector adapter.

## Portable verification and limits

Five new behavioral regressions compile the actual type/core/wrapper additions
and changed callback invocation block with injected hooks and strict C99
`-O2 -Wall -Wextra -Werror`. Independent 128-byte vectors verify nested service/
callback ancestry and saved returns after both native query/callback storage are
overwritten. The original callback still executes once under a sticky emission
failure; its errno survives. Suppressed retirement remains honestly live after
that fault. Fixed questions, every truncated question, case normalization,
compressed/unrelated names, wrong types/classes/headers, disabled unreadable input,
worker error versus bad-header conversion, summary maxima and complete/short/
failed/interrupted writes are covered. A deterministic 4,096-input bounded mutation
pass also exercises the classifier without clock/trace/identity work. These are host tests of actual additions,
not compilation or execution of the complete native source tree.

The separate opt-in `TestServiceFoundationPinnedSources` admits all six complete
postimages through the exact Go checker, detects a changed final preimage without
partial admission, and reads back unchanged original bytes. Sources are the
public checksum-pinned host reconstruction used for source review, not new native
installed-key authentication. The generator's independent `--check` reproduces
the reviewed patch and manifest. The default suite skips this source-dependent
test when public preimages are absent; the explicit command below must pass.

```sh
NOMVIUM_SERVICE_SOURCE=/path/to/reviewed/usr.sbin/unbound \
  sh tools/go.sh test -count=1 -v -run TestServiceFoundation ./tools/research-patch
python3 tools/native/udp-service-patch.py --check /path/to/reviewed/usr.sbin/unbound
sh tools/go.sh test -race -count=1 ./tools/research-patch
sh tools/go.sh test -run '^$' -fuzz '^FuzzPatch$' -fuzztime=3s -parallel=2 ./tools/research-patch
make verify
```

Pending/timer/socket/reply/service-action probes remain absent. Successful worker
delivery omits pending ancestry; full lifetime checking must reject the incomplete
graph. Interested callbacks other than the daemon worker also lack a worker outcome
and cannot satisfy complete coverage. The single-worker/thread fixture is a
required configuration, not enforced by this partial patch. Do not promote it to
the native matrix or install it. Complete placements and fresh authenticated
unchanged/diagnostic builds and controls remain #55; collection/matrix stay #56/#57.
Earlier failures, backend adoption, performance/soak, M1 and personal use remain
unaccepted. The previous standalone core native receipt is unchanged and cannot
be rebound to this integration.

## Candidate-specific portable receipt

On 2026-10-11T00:55:57.109460+00:00, clean signed source
`9f6376f76cbc66f8f89ea3f6ee66b2b061b48eb9`, tree
`0ff62729fc7bed3451501ab1c5d91213b5cade19`, base
`24fc5061bae1c69166a1dbd5a890e39bfb54b477` passed `make verify`: 199 Python tests,
Go formatting/vet/tests, local secret/policy/link/ShellCheck checks and OpenBSD
cross-builds. The three explicit `TestServiceFoundation` tests and independent
six-source generator check passed with the pinned public host preimages; their
original files were unchanged. The checker race suite passed; bounded two-worker
patch fuzzing completed 59,145 executions without a failure. The added C classifier
mutation pass is separate from that patch-parser count.

All three actual-fragment fixture modes also passed with host AddressSanitizer and
UndefinedBehaviorSanitizer, strict warnings and frame pointers: self-test, nested
lifecycle and worker outcomes. Their children completed and temporary source/
executables were removed; source remained clean at the same identified candidate.
This is portable memory/undefined-behavior evidence, not native compiler/runtime
qualification. Trusted SSH signature and author DCO were checked separately.

Local ignored logs are retained with these SHA-256 identities:

| Receipt | SHA-256 |
|---|---|
| `verify-code.log` | `b4c59ddc5f2c72c0c1a44fe2b16808a3d7cbb985681747b68cb82d2ba4e9a422` |
| `exact-source-code.log` | `412501d726d3827686be6d5fe2079d9092b7bfbd80648a3aff5f8f721f84f318` |
| `race-code.log` | `04a864418a03c38f2ee5fdd7357411d104b215a27bec559979e1207b8a39bafb` |
| `fuzz-code.log` | `e11c53d313a8282270543ff6e5c9f0525f736ed9d5555dbdcebf8b2c631c6443` |
| `service-sanitizers-code.log` | `775a4d2d592078c02cd13abfca5a6cda6d096fa6bd8d6e4fcf74f3880a2082b2` |
| `verify-working.log` | `1ca8f79af72e5f5850edf8759c384493fb5c2b485df1a3d8d00b322532933112` |

The initial pre-commit working-tree verification failed on the outer diff's
upstream context whitespace in a foundation regression. The scoped attribute and
added-source checks corrected it; the failed log remains retained above. No native
attempt, failed runtime or historical receipt is replaced. This documentation-only
receipt addition does not rebind the executed source candidate; the final PR head
requires fresh clean `make verify` and signing/DCO checks before review.
