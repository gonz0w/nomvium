# Outgoing UDP send boundary research placement

[#101](https://github.com/gonz0w/nomvium/issues/101) extends the merged
[socket component](socket-binding-placement.md) under the
[scoped Test Design](../milestones/M1/SEND-BOUNDARY-TDD.md),
[probe EDD](../milestones/M1/UDP-PROBE-EDD.md) and
[complete Test Design](../milestones/M1/UDP-PROBE-TDD.md).
PROBE-03–PROBE-08 apply to this portable send-call component. No native diagnostic
resolver is built/run; existing native receipts retain their original candidates.

## Source and behavior

The [cumulative six-target patch](../../tools/research-patch/fixtures/udp-send.patch)
has SHA-256 `c295cff76ff1521c7a986338843f75d157403955ecb833a1a3a5fe3acd1728cd`.
The [manifest](../../tools/research-patch/fixtures/udp-send.json) records original
preimages and complete postimages; the [Go plan](../../tools/research-patch/send.go)
independently pins all identities. All five earlier artifacts/generators/plans remain
unchanged, as does emitter core SHA-256
`8aa79dda6c821ec3c8c34c049d4e734f7e44a657310eb6412c091aedcc94bb9e`.
Only three complete postimages change from the socket component: outside_network.c,
netevent.c and netevent.h. No native source/build input or installed software changes.

After successful original ID and port selection, snapshot pending service/attempt/
case, socket generation, actual FD, selected ID and requested length. Header bytes
must match the selected ID; bytes are bounded to 12–65,535. Original send uses
`sldns_buffer_begin` with `sldns_buffer_remaining`, which can differ from limit.
Entry event 7 and return event 8 use a copied value and actual Boolean result.
A return never dereferences original pending/socket/buffer metadata. Both probes
preserve errno. Invalid diagnostic metadata or non-Boolean results stop coverage
with a sticky fault while original calls and truth-value branches continue.

There is no send pair on selection failure. On send failure original port release
precedes never-armed pending/timer cleanup; no outgoing count increment or response
arm occurs. Success increments the original outgoing count and arms the timer.
Queued promotion retains original failure callback order even when it frees the
modeled service before pending cleanup. Shared socket use retains its generation
while allocating a fresh pending attempt. Send-call records cannot establish a
successful syscall, complete transmitted bytes, received reply or packet match.

## Portable checks

The [generator](../../tools/native/udp-send-patch.py) reads and validates all six
preimages before constructing anything. `--check` reproduces patch, manifest and
[bounded postimage excerpts](../../tools/native/udp-send-context.h), SHA-256
`f79442d9a4e46a0ab9f27b51bdd4e6eb43bed1ce98757cfee12508e980743f09`.
Both original NLnet Labs BSD notices are retained. Only trailing whitespace is
normalized; excerpts never become native build inputs. Tests extract helper/core
additions from the actual patch, rather than trusting a separate helper copy.

Eleven behavioral tests compile actual patched `select_id`, `select_ifport`,
`portcomm_loweruse`, `randomize_and_send_udp`, `pending_udp_query`, `pending_delete`,
`outnet_send_wait_udp` and the timer constructor/disable/set/delete/dispatch bodies.
Both explicit randomization and `DISABLE_EXPLICIT_PORT_RANDOMISATION` branches use
strict C99 optimization and warnings as errors. Native port/interface/pending/timer
structures are excerpted; surrounding service/network/communication/buffer/library
interfaces are modeled with injected hooks. Retry limits of three are fixture-only;
native macros remain unchanged. Timer expiry is a fail-fast stub outside this slice.

Independent complete 128-byte vectors check success/failure, remaining length,
ID collision, IPv4/IPv6, FD zero, ID 65,535, queued success/failure, explicit shared
socket with a second attempt and nested callback ancestry through service freeing.
A direct helper return uses its saved value after input metadata and wire storage
are overwritten and freed. Self-tests check absent/off/untagged zero work,
unreadable disabled inputs, no family, socket selection failure, ID exhaustion,
12/65,535-byte bounds, null wire, header mismatch, invalid ancestry/FD/ID/result,
clock and trace failures. Actual send bodies still call the injected native send,
increment and arm under sticky faults and invalid diagnostic lengths/IDs. Original
errno and cleanup remain; summary live objects honestly remain nonzero after faults.
The helper reads only the two header bytes; these checks do not validate whole packets.

Explicit source-bound Go tests independently admit all complete postimages, retain
original bytes and reject final-preimage drift without partial output. Default
source tests skip without public preimages; explicit runs must pass separately.
Host byte equality does not establish native installed-key authentication.

```sh
NOMVIUM_SERVICE_SOURCE=/path/to/reviewed/usr.sbin/unbound \
  sh tools/go.sh test -count=1 -v -run 'Test(Service|InitialTimer|PendingLifetime|ResponseTimer|SocketBinding|SendBoundary)Foundation' ./tools/research-patch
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

New helpers use BSD-3-Clause. Exact upstream diff context uses a patch-specific
whitespace attribute; added lines are checked separately. Removal restores unchanged
private-build source control. Refresh requires reviewed identities and affected
qualification. No wrapper/whitelist change, dependency or runtime fix is adopted.

## Remaining acceptance

Reply lookup/service actions/full graph, native diagnostic compilation, actual syscall
and event timing, source/build/confinement/matched controls, collector raw-trace/
summary/packet authentication and full matrix remain open in #55/#56/#57. M1,
backend adoption, performance/soak, historical DNSSEC/continuity failures and personal
use remain unaccepted. Earlier failed reports and skipped/unmeasured cases remain.

## Signed implementation receipt

Clean executed implementation `79f5d1bd71be3828ed3c4384466297bc6afa2ae7`, tree `c5f3749a8fd4a6ca5afdd87c6c8d886c10c87bf2`,
resolved base `fbef0be4e6fa061d75a4a33cfbd982ae0a537003`, intended Conventional Commit PR title
`test(dns): add outgoing UDP send boundary placements`. Fresh verification began
`2026-10-11T18:05:49.045382+00:00` on macOS/arm64, Python 3.14.7, Go 1.27.1.
Trusted SSH ED25519 signature and matching author DCO are verified separately.

- Clean `make verify` passed repository/link/license/action checks, ShellCheck,
  246 Python tests, Gitleaks, Go format/vet/tests/builds and OpenBSD/amd64 tooling
  cross-builds. Cross-builds establish no native resolver support.
- Thirteen explicit foundation tests passed without skips; all six generators
  reproduced exact artifacts/excerpts. All 413 original source files and their
  modes remained unchanged, along with prior partial artifacts/generators/core.
  Complete postimages differ from the socket component in only three reviewed files.
- Checker race passed; bounded `FuzzPatch -fuzztime=3s -parallel=2` completed
  214,624 executions. This is not exhaustive proof.
- ASan/UBSan strict compilation passed. Thirteen explicit-randomization and twelve
  disabled-randomization scenarios passed without diagnostics: selftest, success,
  failure, remaining, collision, ipv6, queued, queued-failure, fd-zero, max-id, saved,
  nested; explicit additionally shared. Patched source excerpts are generator-bound
  and helper/core code is extracted from the patch; surrounding types remain modeled.
- Every child completed; temporary compilation/source/executables were removed.
  HEAD remained unchanged and checkout clean after verification.

Ignored source-bound local log SHA-256 identities:

| Check | SHA-256 |
| --- | --- |
| verify | `87dc8dcd18960e48326988936268bb0c0e503f3ed64ed1c721e413cdafcb76aa` |
| source | `9aeb9bd19209f5d4cd5817ed6381d6bf8b8d2dd74f1aecc0d80226d83349a087` |
| sanitizers | `e9f0d90edfcc96ebdab2b856f039e80120ce0594e9330a9790405893acbb1e2d` |
| race | `555de5cf9fa36b2465f948d86724b04da0cabc9639bf48152f65c145689ca25e` |
| fuzz | `2b9334c413a08fe0ace31da88e1848f45773a8c79fd57b2824ede7e51ec1a140` |

The later docs-only receipt commit leaves the executed implementation unchanged.
The PR records final head/tree/base/title and fresh clean full verification. No
native resolver, actual syscall/event timing, trace/packet correlation or full
graph/matrix was collected. Earlier failed native and working fixture reports
retain original candidates and limitations; none is converted to a pass. No broader
gate, runtime support, stability or personal-use acceptance is established.
