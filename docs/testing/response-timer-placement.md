# Pending response/delay timer research placement

[#97](https://github.com/gonz0w/nomvium/issues/97) extends the merged
[pending component](pending-lifetime-placement.md), under the
[scoped Test Design](../milestones/M1/RESPONSE-TIMER-TDD.md) and
[complete EDD](../milestones/M1/UDP-PROBE-EDD.md). This is portable source-placement
evidence. No diagnostic resolver was compiled or executed natively.

## Cumulative source and behavior

The [six-target patch](../../tools/research-patch/fixtures/udp-response.patch) has
SHA-256 `de2739edcfac1f11fef47030b828e9166930964ab4fd9384cf2c317058f49de5`.
The [manifest](../../tools/research-patch/fixtures/udp-response.json) retains all
original preimages and independently reviewed complete postimages. The
[compiled-in plan](../../tools/research-patch/response.go) does not trust caller
manifests. All three earlier partial artifacts and the core remain unchanged.
Core SHA-256 is `8aa79dda6c821ec3c8c34c049d4e734f7e44a657310eb6412c091aedcc94bb9e`;
the earlier native receipt cannot qualify these new placements.

After pending/timer allocation succeeds, the timer receives copied service/pending/
attempt/case ancestry and a fresh ID. Queued timers remain generation 0 until an
actual arm; queued-copy failure retires timer before pending. Existing arm probes
now capture requested milliseconds for response/delay roles while retaining
initial duration 0. Response/delay bounds are 1–60,000 ms. Negative/overflowing/
fractional-millisecond requests cause sticky lost coverage; the original library
call and enabled flag still execute. Actual add/delete returns remain explicit.

Response expiry snapshots role 2/generation ancestry and enters stage 14 with -2.
In the original delay branch, the existing native callback changes to delay-close
and research role becomes 3 before its next arm. The same timer ID receives a new
generation; expiry and dispatch returns retain their original role/generation.
Delay entry is stage 15/error 0. Original port/pending cleanup and waiting-query
service occur before saved return probes, which read no retired timer/pending/
service storage. Copied ancestry remains usable after actual service free. Native
queue/no-delay/nullable interested-callback paths, calls and errno remain unchanged.

## Portable checks

The [generator](../../tools/native/udp-response-patch.py) validates every original
preimage before constructing outputs. `--check` reproduces the patch, manifest and
bounded public [source excerpts](../../tools/native/udp-response-context.h) without
writes. Both original NLnet Labs BSD notices are retained, with trailing-whitespace
normalization only. The excerpt is a portable test input, never a native build
input, SHA-256 `1f106f40cca0648c33f8506cfae4e686da2d446ee97cb05a0ea51cd77f49ecd0`.
Actual core/helper additions are extracted from the reviewed patch for compilation.

Ten behavioral tests compile actual patched timer functions, pending constructor/
destructor and response/delay callback bodies with strict C99
`-O2 -Wall -Wextra -Werror` and injected allocation/event/send/clock/trace hooks.
Independent complete 128-byte vectors check expiry, service retirement, role/arm
changes, delay cleanup after service free, nullable callbacks, waiting-list rejection
of delay, queued/never-armed cleanup, failed library returns, non-timeout rejection
and exact timer/pending storage reuse before saved returns. Both 1/60,000 ms bounds
and implicit cancellation are observed. Self-tests cover disabled/untagged zero work,
unreadable disabled metadata, all constructor failures, invalid durations, initial
compatibility, wrong role/ancestry/zero arm, wrap and sticky clock/trace faults.
Original native calls/flags/errno remain observable even when diagnostics stop;
faults retain honest nonzero live counts after native cleanup.

Explicit Go checks admit all complete postimages, read back unchanged original
bytes and reject final-preimage drift without partial admission. Default tests skip
source-dependent cases when public preimages are absent; explicit checks must pass
separately. Host equality is not new native installed-key/source-copy authentication.

```sh
NOMVIUM_SERVICE_SOURCE=/path/to/reviewed/usr.sbin/unbound \
  sh tools/go.sh test -count=1 -v -run 'Test(Service|InitialTimer|PendingLifetime|ResponseTimer)Foundation' ./tools/research-patch
python3 tools/native/udp-response-patch.py --check /path/to/reviewed/usr.sbin/unbound
python3 tools/native/udp-pending-patch.py --check /path/to/reviewed/usr.sbin/unbound
python3 tools/native/udp-initial-timer-patch.py --check /path/to/reviewed/usr.sbin/unbound
python3 tools/native/udp-service-patch.py --check /path/to/reviewed/usr.sbin/unbound
sh tools/go.sh test -race -count=1 ./tools/research-patch
sh tools/go.sh test -run '^$' -fuzz '^FuzzPatch$' -fuzztime=3s -parallel=2 ./tools/research-patch
make verify
```

The patch-specific whitespace attribute preserves exact upstream context; new
source lines retain normal checks. New helpers are BSD-3-Clause. Removing the
cumulative research diff restores unchanged source control; updates require fresh
identity review and qualification. No runtime dependency, native build input,
wrapper/whitelist change or installed patch is adopted.

## Remaining acceptance

Send/socket/reply/service-action placement and complete service callback ancestry
remain absent. Actual event timing, native diagnostic compilation/emission, raw
trace/summary/packet authentication, complete graph and matched DNS outcomes remain
unqualified. A requested duration is not a measured deadline or dispatch lateness.
Failed library returns and rejected events cannot pass expiry coverage. #55 owns
remaining placements/build controls, #56 collection and #57 the matrix. Historical
failures, M1/backend/performance/soak and personal use stay open. Do not install this
partial candidate or rebind earlier native receipts to it.

## Working failure retained

The initial uncommitted full verification ran 224 Python tests and failed only
`test_markdown_hard_breaks_are_allowed`: the generated response context ended with
an extra blank line. The generator now strips terminal empty lines as part of
trailing-whitespace normalization; patch bytes and source postimages are unchanged.
This working failure is not passing candidate evidence. Its original local log
SHA-256 is `79c8220c14979f1426552027fad9d19c53d6f6479f7013ff8e42fb6a941cd7f2`.

## Signed implementation receipt

Clean executed implementation `29c4db1cd9e7b94f7a2872fb9676edb19fd79809`, tree `dfc23c8821900f4e4f0d61bee5397684a050fefe`,
resolved base `bf9753334cadc66ad6d480a32e9500357a96c2e8`, intended Conventional Commit PR title
`test(dns): add response and delay timer placements`. The fresh run started at
`2026-10-11T12:16:36.049013+00:00` on macOS/arm64, Python 3.14.7, Go 1.27.1.
Trusted SSH ED25519 signature and matching author DCO were verified separately.

- Clean `make verify` passed repository/link/license/action checks, ShellCheck,
  224 Python tests, Gitleaks, Go format/vet/tests/builds and OpenBSD/amd64
  tooling cross-builds. Cross-builds establish no native resolver support.
- Nine explicit service/initial/pending/response foundation tests passed without
  skips; all four generators reproduced exact patches/manifests/excerpts. All
  original pinned source bytes and historical artifacts/core remained unchanged.
- Checker `-race -count=1` passed. `FuzzPatch` completed 155,107 executions over
  three seconds with two workers; bounded fuzz is not exhaustive parser proof.
- Strict ASan/UBSan compilation and all eleven modes (`selftest`, `expiry`,
  `delay`, `waiters`, `no-interest`, `queued`, `copy-failure`, `rearm`, `minimum`,
  `rejected`, `reuse`) passed without diagnostics. Original callback bodies came
  from the generator-bound postimages, with helpers extracted from the patch.
- Every child completed; temporary compilation/source/executables were removed.
  HEAD remained unchanged and the checkout stayed clean after verification.

Ignored source-bound local log SHA-256 identities:

| Check | SHA-256 |
| --- | --- |
| verify | `1516153744fb437e97405c74ca5b69a20d870782c79f9ef1dec27e509a66425a` |
| source | `4bf1470891975cc06051c0ddbfca3768a7f189b51ac86d53c0cc0935b2ec71af` |
| sanitizers | `3add6451d7bafb65841072b08c2dd83c0d1f7bdeb00c0a00fd2cc3e4d5404116` |
| race | `dfdba600c3a7e9c16d10f5b15d1b1ca77ce1c2a6dde96825f4e7ac80eeb0e1a8` |
| fuzz | `bc2404ed389d6dc51f97fb3c27d000a67466ee912a6eddbe9acd27124f927f83` |

A later docs-only receipt commit does not change executed implementation. The PR
records its exact final head/tree/base/title and a fresh clean full verification.
No native diagnostic resolver was built/run, no native trace or graph was collected,
and no broader acceptance gate was satisfied. Earlier native and partial receipts
retain original candidates and limitations.
