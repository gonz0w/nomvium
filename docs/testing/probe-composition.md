# Portable UDP probe composition

[#107](https://github.com/gonz0w/nomvium/issues/107) joins the merged
[callback/action component](service-callback-placement.md) under the
[scoped Test Design](../milestones/M1/PROBE-COMPOSITION-TDD.md),
[probe EDD](../milestones/M1/UDP-PROBE-EDD.md) and
[complete Test Design](../milestones/M1/UDP-PROBE-TDD.md).
PROBE-03–PROBE-08 apply to portable composition only. No native instrumented
resolver is compiled/run and no native receipt is rebound to this candidate.

## Immutable source and scope

The unchanged [cumulative callback patch](../../tools/research-patch/fixtures/udp-callback.patch)
SHA-256 is `cd8e4c8ca568b927b686fe4f5a7f84e6f4cfd2d070d5211b14674b758b2e886a`.
Its six complete pre/postimages, eight earlier partial artifacts/manifests/plans/
generators and existing helper/core implementation remain unchanged. Emitter core
SHA-256 is `8aa79dda6c821ec3c8c34c049d4e734f7e44a657310eb6412c091aedcc94bb9e`.
[Composition manifest](../../tools/research-patch/fixtures/udp-composition.json)
reuses those identities and independently binds the
[bounded context](../../tools/native/udp-composition-context.h), SHA-256
`161614758228ee428150ea26786cb544fe7e10b8cbae4c6b80380a6b76be7901`.
The [generator](../../tools/native/udp-composition-context.py) checks all six original
preimages before constructing outputs and reproduces the unchanged callback
artifact, then excerpts its complete selected bodies. Both NLnet Labs BSD notices
and only trailing-whitespace normalization remain. Context never becomes a native
build input. No installed software, resolver source or runtime behavior changes.

The portable [C harness](../../tools/native/udp-composition-test.c) compiles helpers/
core extracted from the actual unchanged patch and actual selected postimage bodies:
timer operations/dispatch, initial send callback, pending creation/deletion/comparison,
port selection/last use, send/queue, reply lookup, serviced callback/full interested
callback list, response/delay callbacks, shared `serviced_node_del` and complete
`worker_handle_service_reply`. The actual worker header branch calls the recorded
bad-header outcome before the injected mesh hook. The actual shared retirement body
releases its modeled region, deletes the initial timer, emits service end and frees
service storage; later return probes use copied tickets.

Service creation/tagging/initial-arm orchestration and complex `serviced_delete`
surroundings are modeled. Injected event/clock/trace/network/tree/address/buffer/
encoding/region/cache/mesh interfaces supply fixed public test inputs and observable
counters. No real socket, event registration, compiler ABI, native deadline, DNS
client answer, TCP or DNSTAP is qualified. Fixed port/retry fixtures retain their
scope; these cannot qualify all resolver branches or historical failures.

## Independent joined flows

Five Python tests compile strict optimized C99 with warnings as errors in both port
configurations, compare every complete 128-byte emission to independently packed
values and compare the separately exported C summary. All four disabled flows
execute the same body/counter checks with zero allocation/sample/emission work.
Clock/trace faults preserve the native path and incomplete summary/live counts;
failed trace injection copies the attempted record for diagnosis, not successful
native USER coverage. Native cleanup and errno checks apply independently.

| Fixed flow | Records | Pending / timers / sockets | Receives / callbacks | Dispatches / conversion |
| --- | --- | --- | --- | --- |
| Positive | 32 | 1 / 2 / 1 | 1 / 4 | 0 response, 0 delay, 0 conversion |
| Silent retry/exhaustion | 64 | 2 / 3 / 2 | 0 / 13 | 2 response, 2 delay, 0 conversion |
| Wrong ID then accepted | 33 | 1 / 2 / 1 | 2 / 4 | 0 response, 0 delay, 0 conversion |
| Bad opcode | 32 | 1 / 2 / 1 | 1 / 4 | 0 response, 0 delay, 1 conversion |

Each flow has one service. Actual initial dispatch/callback creates the first
pending send and response arm. Wrong ID observes an unmatched receive without
cancel/delivery, then an accepted receive. Positive/bad-opcode flows cancel the
response arm and have no response-expiry dispatch. Bad opcode enters serviced and
worker callbacks with no network error, then the actual worker branch passes
`NETEVENT_TIMEOUT` to modeled mesh without attributing it to an expiry.

The silent flow starts a fresh pending attempt/ID and distinct socket/FD on its
first actual timeout decision, exhausts its retry on the second, retires the service
and initial timer before the saved serviced/expiry returns, and then dispatches
both delay-close arms after service retirement. Each delay callback retires its
socket/timer/pending before its saved callback/dispatch returns. Native enabled
flags are cleared at dispatch; setting the delay arm does not insert an extra
cancellation. Requested duration and injected clock samples are not real deadlines.

The Python gate writes twenty disposable emitted-byte/summary pairs and explicitly
runs [Go composition tests](../../tools/udp-probe-record/composition_test.go). The
existing decoder and lifetime checker admit all eight complete enabled flows and
eight disabled flows, and reject four faulted receipts without partial counts.
Independent expected counts above do not come from checker output. Tests additionally
reject every incomplete prefix, erased/resequenced worker outcomes, forged ancestry/
returns/arms/worker fields, changed bad-header attribution, stale expiry and all
summary faults/count disagreement. Default standalone Go runs skip only this external
fixture test; the Python gate explicitly provides the inputs and rejects any skip.
The checker implementation and acceptance rules are unchanged.

These summaries and raw payloads are injected portable observations. This join does
not authenticate native USER/syscall records, owned processes or daemon stderr;
no synthetic envelope is promoted to a native capability result.

```sh
python3 tools/native/udp-composition-context.py --check /path/to/reviewed/usr.sbin/unbound
NOMVIUM_SERVICE_SOURCE=/path/to/reviewed/usr.sbin/unbound \
  sh tools/go.sh test -count=1 -v -run 'Test(Service|InitialTimer|PendingLifetime|ResponseTimer|SocketBinding|SendBoundary|ReplyLookup|ServiceCallback)Foundation' ./tools/research-patch
.tools/venv/bin/python3 -m unittest discover -s tools/tests -p test_udp_composition.py -v
sh tools/go.sh test -race -count=1 ./tools/research-patch ./tools/udp-probe-record
sh tools/go.sh test -run '^$' -fuzz '^FuzzLifetimes$' -fuzztime=30s -parallel=2 ./tools/udp-probe-record
sh tools/go.sh test -run '^$' -fuzz '^FuzzPatch$' -fuzztime=3s -parallel=2 ./tools/research-patch
make verify
```

New harness/generator/tests use BSD-3-Clause and existing development tools. No
runtime dependency, product patch policy, whitelist, native build input or tracking
automation is added. Removing these tests leaves the unchanged research patch and
private-build controls intact. Source refresh requires renewed identity review.

## Failed working checks retained

Two exploratory silent/off-silent runs failed an overly high fixture cancellation
count. Original dispatch already clears the enabled flag, so delay-arm setup does
not cancel; expected count changed from four to three. The first five-test Python
run then failed its Go join build because the test used `Size` instead of the
existing `RecordSize` constant. Its next run failed six ordinary/wrong-ID/bad-opcode
joined subcases because the expected callback count was five rather than four
(initial dispatch, initial callback, serviced callback, worker). Silent and fault/
disabled cases passed there. Expected counts and the test constant were corrected;
original patch/helper/checker control flow and acceptance rules did not change.
The failed working results remain separately identified, not signed-candidate passes.

The first sanitizer run aborted in the silent fixture; its initial wrapper retained
the child failure but omitted captured stderr. A diagnostic repeat retained the
ASan global-buffer-overflow report: the new service factory supplied manually declared
query lengths two bytes beyond its fixed arrays, allowing the selector to read past
the shorter silent array while trying the positive case. Fixture lengths now use
`sizeof(array)-1`. The unchanged selector/patch/checker received no runtime fix.
Both failed sanitizer attempts remain failed, with the detailed repeat identified below.

Ignored local log SHA-256 identities:

| Working check | SHA-256 |
| --- | --- |
| composition-working-2.log | `541a084a410b43a95b8882fea35556ceff5c4ba5eac63424adf26414169515ec` |
| composition-working-off-2.log | `541a084a410b43a95b8882fea35556ceff5c4ba5eac63424adf26414169515ec` |
| composition-working-tests.log | `ec189d7cba40e99d4d1e74f687bdbba9d2a1a437ec1223d176ef7d27ef4a7fda` |
| composition-corrected-tests.log | `0288a6c95f408e07291113e8bcd99b578c777a0184f9cc91875da1a197b2f4ae` |
| composition-working-sanitizers.log | `4e00b3c0bc0940f9f90a98f6c58f1f228b6ecc8d1836a75c6726af8f15d674b8` |
| composition-sanitizers-diagnostic.log | `1727f28bca1879497d90d9b7c9e6670df1ed22a40a44817a982c72a40fd53351` |

## Remaining acceptance

Only these four modeled flows are composed. Uncommon immediate callback ancestry,
caps/backup error conversion, TCP, complex service creation/destruction and further
branch qualification retain prior limitations. Native exact source/build/config/ABI,
matched controls, successful syscall/read/packet and authenticated trace/summary joins,
client outcomes and the forty-trial matrix remain open in #55/#56/#57. Native M1,
original DNSSEC/continuity failures, backend adoption, performance/soak, product patch
policy and personal use remain unaccepted. No runtime fix or production tuning.
