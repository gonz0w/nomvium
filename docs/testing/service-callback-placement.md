# Serviced UDP callback/action research placement

[#105](https://github.com/gonz0w/nomvium/issues/105) extends the merged
[reply lookup component](reply-lookup-placement.md), under the
[scoped Test Design](../milestones/M1/SERVICE-CALLBACK-TDD.md),
[probe EDD](../milestones/M1/UDP-PROBE-EDD.md) and
[complete Test Design](../milestones/M1/UDP-PROBE-TDD.md).
PROBE-03–PROBE-08 apply to this portable component only. No native instrumented
resolver is built/run; prior native receipts retain their original candidates.

## Source and placement

The [cumulative six-target patch](../../tools/research-patch/fixtures/udp-callback.patch)
has SHA-256 `cd8e4c8ca568b927b686fe4f5a7f84e6f4cfd2d070d5211b14674b758b2e886a`.
The [manifest](../../tools/research-patch/fixtures/udp-callback.json) retains original
preimages and complete postimages; the [Go plan](../../tools/research-patch/callback.go)
uses independent reviewed constants. All seven earlier partial artifacts/generators/
plans and core SHA-256
`8aa79dda6c821ec3c8c34c049d4e734f7e44a657310eb6412c091aedcc94bb9e`
remain unchanged. Only outside_network.c, netevent.c and netevent.h postimages change
from the reply component. No native source/build input or installed software changes.

Before `serviced_udp_callback` clears `sq->pending`, copy tagged service/case,
pending ID/attempt and original error into a reason-16 entry frame with fresh
invocation and saved parent. All six original returns use only the saved ticket,
including after worker callbacks and service retirement. Entry does not retain
service/pending pointers. Missing/mismatched tagged ancestry, out-of-enum errors,
identity wrap and stack overflow lose coverage without changing original control flow.
Disabled/untagged helpers allocate/sample/emit nothing; helper emissions preserve errno.
Immediate callbacks lacking a pending tag are not qualified by this component.

At the actual original decisions emit event 21: reason 9 UDP retry, 10 EDNS
fragmentation/no-EDNS fallback, 11 TCP fallback. Record the original resulting
status after its assignment and before the existing dependent call. Status 0..7
comes from the pinned enum. The record contains saved service/case and current
parent callback only, and denotes a decision rather than successful transport.
Validate the current complete parent snapshot before action emission.

Existing reason-17 interested-worker entries inherit pending ID/attempt only from
a matching validated reason-16 parent. Parent-free initial service delivery remains
supported. Workers and saved returns retain their actual errors/results. Caps,
backup or dependent-send failures can convert the error before worker delivery;
those records preserve the conversion. The current lifetime ledger does not qualify
a full chain with mismatched parent/worker errors; no acceptance is inferred from
these component vectors. Original retry thresholds, list removal, backup/restore,
RTT/EDNS calls, caps branches and service freeing remain unchanged.

## Portable checks

The [generator](../../tools/native/udp-callback-patch.py) validates all six original
preimages before constructing any output. `--check` reproduces patch/manifest and
[bounded public postimage excerpts](../../tools/native/udp-callback-context.h), SHA-256
`2438d66a43c6be8ae0fe38c1bd7a47127dcdf989ffcb9a7ee27769335cf0d2d5`.
Original NLnet Labs BSD notices remain; only trailing whitespace is normalized.
Excerpts never become native build inputs. Helper/core code compiles from the
actual diff, not a separately trusted helper implementation.

Ten behavioral/identity tests compile actual patched `serviced_udp_callback`, full
`serviced_callbacks` and prior ID/port/send, pending comparison/constructor/destructor,
reply lookup, wait-list promotion and timer operations in both port modes. Strict
C99 optimization and warnings as errors apply. Pending/port/timer/callback structures
and status enum are excerpted. Network/service/communication/buffer/tree interfaces
are modeled; the bounded two-key tree invokes actual `pending_cmp`. UDP encoding,
TCP initiation, infra cache, caps/parser, region allocation and complex service
cleanup internals are injected hooks. Direct timeout entry models its caller;
native expiry/delayclose, event registration and DNSTAP are not executed.

Independent complete 128-byte vectors cover ordinary/error/exhausted delivery,
fragment-size and UDP retries, FORMERR/NOTIMPL/malformed-EDNS fallback, TCP EDNS/plain
decisions, new pending attempt with distinct DNS ID and socket identity/FD, failed
UDP initiation, multiple workers, buffer restoration, backup allocation failure,
deregistration, missing/mismatched caps names, EDNS learning with/without DNSSEC and
nonpositive/long RTT guards. Native branch hooks independently assert pending clearing,
service-tree/list removal, statuses/retry counters, parser invocation, cache calls,
worker errors, cleanup and errno. Nested actual-body vectors preserve outer parents;
a direct saved frame survives pending metadata overwrite/free before action/return.
Service freeing occurs before its callback return emission in actual-body fixtures.

Self-tests retain absent/off/untagged zero work, unreadable disabled input, missing/
mismatched pending tags, case/error/action/status bounds, ID wrap, bounded stack,
worker-parent mismatch and sticky clock/trace failures. Actual native branches and
cleanup still run under diagnostic failure, leaving honest lost coverage/live counts.
The original backup-allocation failure leaves `svcd_overhead` at the reply length;
the fixture checks this and resets its modeled counter only for teardown. No resolver
patch fixes or qualifies that observation.

Explicit Go source tests independently admit all six complete outputs, retain original
bytes and reject final-preimage drift without partial output. Default source tests
skip without public preimages; explicit runs must pass separately. Host equality
cannot establish native installed-key source authentication.

```sh
NOMVIUM_SERVICE_SOURCE=/path/to/reviewed/usr.sbin/unbound \
  sh tools/go.sh test -count=1 -v -run 'Test(Service|InitialTimer|PendingLifetime|ResponseTimer|SocketBinding|SendBoundary|ReplyLookup|ServiceCallback)Foundation' ./tools/research-patch
python3 tools/native/udp-callback-patch.py --check /path/to/reviewed/usr.sbin/unbound
python3 tools/native/udp-reply-patch.py --check /path/to/reviewed/usr.sbin/unbound
python3 tools/native/udp-send-patch.py --check /path/to/reviewed/usr.sbin/unbound
python3 tools/native/udp-socket-patch.py --check /path/to/reviewed/usr.sbin/unbound
python3 tools/native/udp-response-patch.py --check /path/to/reviewed/usr.sbin/unbound
python3 tools/native/udp-pending-patch.py --check /path/to/reviewed/usr.sbin/unbound
python3 tools/native/udp-initial-timer-patch.py --check /path/to/reviewed/usr.sbin/unbound
python3 tools/native/udp-service-patch.py --check /path/to/reviewed/usr.sbin/unbound
sh tools/go.sh test -race -count=1 ./tools/research-patch
sh tools/go.sh test -run '^$' -fuzz '^FuzzPatch$' -fuzztime=3s -parallel=2 ./tools/research-patch
make verify
```

New helpers use BSD-3-Clause; patch-specific whitespace attributes preserve exact
upstream context while added lines are checked separately. Removal restores unchanged
private-build source control. Refresh requires reviewed identities and affected
qualification. No dependency, whitelist/wrapper or production patch is adopted.

## Working failure retained

The first complete behavioral run executed ten tests with ten failed subcases:
eight retry cases kept a constant modeled DNS ID, causing the original ID selection
to exhaust its collision budget; two backup-failure cases incorrectly expected the
original overhead counter to clear without a successful backup. Fixtures now use a
distinct retry DNS ID and independently preserve the original failure counter before
modeled teardown. The failed working run remains failed, separately from signed
candidate evidence. Resolver control flow and patch bytes did not change. Ignored
local `callback-working-tests.log` SHA-256: `91b701cd457343ca3b124ff62f7787dcc11ab2683783a63baca95fd2b559c693`.

## Remaining acceptance

Full source composition and lifetime-graph admission, native matched diagnostic
compilation/execution, actual event/syscall/read timing, authenticated raw trace/
summary/packet joins and matched controls/matrix remain open in #55/#56/#57. Native
ABI, M1/backend adoption, earlier DNSSEC/continuity failures, performance/soak and
personal use remain unaccepted. No earlier failed/skipped report is superseded or
rebound. This component establishes no runtime fix or production tuning.

## Signed implementation receipt

Clean executed implementation `7194e0cbc9e2be56888221531c950efd74f11afc`, tree `d02796b5c58840e502a5ef784a6a8a652c4ce1a9`,
resolved base `f0cf9468153753ec87de620522627a0e1e417b4f`, intended Conventional Commit PR title
`test(dns): add serviced UDP callback and action placements`. Fresh verification began
`2026-10-11T19:10:10.403450+00:00` on macOS/arm64, Python 3.14.7, Go 1.27.1.
Trusted SSH ED25519 signature and matching author DCO are verified separately.

- Clean `make verify` passed repository/link/license/action checks, ShellCheck,
  269 Python tests, Gitleaks, Go format/vet/tests/builds and OpenBSD/amd64 tooling
  cross-builds. Cross-builds establish no native resolver support.
- Seventeen explicit foundation tests passed without skips; all eight generators
  reproduced exact artifacts/excerpts. All 413 original source contents/modes
  remained unchanged, along with all earlier native/research-patch files, seven
  prior partial artifacts/generators/plans and emitter core. Complete postimages
  differ from the reply component in only three reviewed targets.
- Checker race passed; bounded `FuzzPatch -fuzztime=3s -parallel=2` completed
  99,779 executions. This is not exhaustive proof.
- Strict ASan/UBSan compilation and all twenty-six modes in each port configuration
  passed without diagnostics: selftest, positive, error, fragment, retry,
  fragment-retry, plain-retry, exhausted, formerr, notimpl, malformed, tcp-edns,
  tcp-plain, multiple, backup-failure, deregister, caps-missing, caps-mismatch,
  edns-negative, dnssec-edns, send-failure, edns-positive, clock-backward, clock-long,
  nested and saved. Context is generator-bound and helper/core code is extracted
  from the actual diff; surrounding interfaces and dependent internals remain modeled.
- Every child completed; temporary compilation/source/executables were removed.
  HEAD remained unchanged and checkout clean after verification.

Ignored source-bound local log SHA-256 identities:

| Check | SHA-256 |
| --- | --- |
| verify | `92531bc6d29eb348523e30a7d1841cb15dd58850654ae81262262ac62c330b43` |
| source | `d3a1249f6e3802b129a72806dccc1031b9726bc5c4db51ffe423c7769f5e6cdd` |
| sanitizers | `7a81076bd01e2eb24d834012d0579a14e066cd23ed3cb0e96d1c51cc2503a64d` |
| race | `6dc2cc03d05b3555693a7a48ef241cedcb5783f2b5d086949b784f7a54d9d4be` |
| fuzz | `765dba367b1759b7c597a5ddcb122da19b8b9101239116c180b6a7acf13df644` |

The later docs-only receipt commit leaves the executed implementation unchanged.
The PR records final head/tree/base/title and fresh clean full verification. The
original failed working fixture run remains separately identified above. No native
diagnostic resolver, actual event/syscall/read timing, complete graph, authenticated
trace/summary/packet join or matched matrix was collected. Earlier failed/skipped
reports preserve their candidates and limits. No broader gate, runtime support,
stability, production patch adoption or personal-use acceptance is established.
