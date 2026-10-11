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
