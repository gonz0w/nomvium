# Pending UDP lifetime research placement

[#95](https://github.com/gonz0w/nomvium/issues/95) extends the merged
[initial timer component](initial-timer-placement.md), under the
[scoped Test Design](../milestones/M1/PENDING-LIFETIME-TDD.md) and
[complete EDD](../milestones/M1/UDP-PROBE-EDD.md). This is portable source-placement
evidence. No diagnostic resolver was compiled or executed natively.

## Cumulative source and behavior

The [six-target patch](../../tools/research-patch/fixtures/udp-pending.patch) has
SHA-256 `bb152f927bcdacdc495f06b9f566361e55ed073847dacae99c0f09d2941dcf00`.
The [manifest](../../tools/research-patch/fixtures/udp-pending.json) retains all
original preimages and independently reviewed complete postimages. The
[compiled-in plan](../../tools/research-patch/pending.go) does not trust caller
manifests. Earlier service-only and initial-timer artifacts remain unchanged, as
does core SHA-256 `8aa79dda6c821ec3c8c34c049d4e734f7e44a657310eb6412c091aedcc94bb9e`.
Their native/portable receipts keep their original candidate identities.

The malloc-owned service explicitly zeros its new attempt counter before fallible
work. Pending metadata is zeroed by original calloc; the tree node stays first.
Only successful pending/timer construction under a tagged service gets a fresh
pending ID and increasing attempt. A failed pending/timer allocation creates
neither. Creation's queued reason records the actual no-FD branch predicate; it
does not establish successful packet copying or queue admission.

Shared deletion keeps original queue unlink, tree deletion, timer deletion and
packet free order, then retires pending before its free. Queued-copy failure also
retires after original timer cleanup and before pending free. End uses copied
service/case/attempt metadata and never reads `p->sq`; it remains safe after service
storage is retired and freed. Original send failures and the native busy flag stay
unchanged. No native outcome is changed to make probes work. Disabled/untagged
paths allocate no probe IDs, sample no clock and emit nothing. Probe helpers retain
errno. Sticky faults suppress further diagnostic work while original cleanup still
executes, leaving honest nonzero live counts rather than manufacturing coverage.

## Portable checks

The [development generator](../../tools/native/udp-pending-patch.py) validates all
six original sources before constructing any output. `--check` reproduces the
cumulative patch, manifest and bounded public
[pending source excerpt](../../tools/native/udp-pending-context.h) without writes.
The excerpt retains NLnet Labs' BSD notice; only trailing whitespace is stripped.
It is a portable test input, never a native build input, and has SHA-256
`3e1734b22a6d06a7792803542c1d0be7813dfc18c6a47cb9e4465586834a8dd8`.
Actual core/helper additions and service initialization assignments are extracted
from the reviewed patch rather than reimplemented by fixtures.

Eight behavioral tests compile the actual patched constructor/destructor bodies
with strict C99 `-O2 -Wall -Wextra -Werror` and injected allocation/timer/packet/
tree/send/clock/trace hooks. Independent complete 128-byte payloads check fresh IDs,
attempts, queue reasons, zero absent/reserved fields and nested callback ancestry.
Cases include ordinary/queued creation, send/copy failure cleanup, pending end
after actual service free, exact-storage reuse, queue middle/head/tail removal and
saved nested callback return after retirement. Self-tests cover poisoned service
initialization, both allocation failures, disabled/untagged/unreadable disabled
metadata, attempt/ID wrap, duplicate tag and sticky clock/trace faults. Original
operations, queue links, busy flags and errno remain independently observable.

Explicit Go source tests admit every complete cumulative postimage, read back
unchanged originals and reject changed final preimages without partial outputs.
Default tests skip the source-dependent cases when the public preimages are absent;
the explicit command must pass separately. Host source reconstruction establishes
portable equality, not new native installed-key/source-copy authentication.

```sh
NOMVIUM_SERVICE_SOURCE=/path/to/reviewed/usr.sbin/unbound \
  sh tools/go.sh test -count=1 -v -run 'Test(Service|InitialTimer|PendingLifetime)Foundation' ./tools/research-patch
python3 tools/native/udp-pending-patch.py --check /path/to/reviewed/usr.sbin/unbound
python3 tools/native/udp-initial-timer-patch.py --check /path/to/reviewed/usr.sbin/unbound
python3 tools/native/udp-service-patch.py --check /path/to/reviewed/usr.sbin/unbound
sh tools/go.sh test -race -count=1 ./tools/research-patch
sh tools/go.sh test -run '^$' -fuzz '^FuzzPatch$' -fuzztime=3s -parallel=2 ./tools/research-patch
make verify
```

The patch-specific Git whitespace attribute preserves exact upstream diff context;
all new source lines retain normal whitespace checks. New helpers are BSD-3-Clause.
Removing the cumulative research diff restores unchanged source control; source
updates require new identity review and affected qualification. No runtime dependency,
native build file, wrapper/whitelist change or installed patch is adopted.

## Remaining acceptance

Pending response/delay timers remain untagged. Send/socket/reply/action placement,
expiry/delay callback placement, real event timing, complete lifetime graph,
diagnostic resolver/native compilation/emission, collector authentication and
matched DNS outcomes remain absent. #55 retains those placements/build controls,
#56 collection and #57 the matrix. Historical failures, M1/backend/performance/
soak and personal use remain unaccepted. Do not install this partial candidate.
