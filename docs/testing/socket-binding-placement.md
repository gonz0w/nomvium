# Outgoing UDP socket binding research placement

[#99](https://github.com/gonz0w/nomvium/issues/99) extends the merged
[response/delay component](response-timer-placement.md), under the
[scoped Test Design](../milestones/M1/SOCKET-BINDING-TDD.md),
[probe EDD](../milestones/M1/UDP-PROBE-EDD.md) and
[complete Test Design](../milestones/M1/UDP-PROBE-TDD.md).
This is portable source-placement evidence; no native diagnostic resolver was built/run.

## Source and behavior

The [cumulative six-target patch](../../tools/research-patch/fixtures/udp-socket.patch)
has SHA-256 `e2dd72b8b9040fa76a3e52ed4ce813f674566f416a94bbf53042e724a5f32c52`. The
[manifest](../../tools/research-patch/fixtures/udp-socket.json) retains original
preimages and complete reviewed postimages; the [compiled-in plan](../../tools/research-patch/socket.go)
uses independent constants, never caller manifest trust. All four earlier partial
artifacts/generators/plans and the emitter core remain unchanged. Core SHA-256 is
`8aa79dda6c821ec3c8c34c049d4e734f7e44a657310eb6412c091aedcc94bb9e`. Earlier native receipts cannot qualify new placements.

A communication point receives a value-only `nv_socket` field; the original UDP
constructor calloc zeroes it. After original outgoing port setup/listening, copy
actual FD and fixed corpus case into a fresh socket generation. Socket boundary
records carry no service/pending/attempt ancestry. Same-case shared use keeps one
generation; closing and reusing a communication object/FD allocates another.
Retirement before last-use close and active IPv4/IPv6 or unused shutdown deletion
uses only copied values, including when a pending's modeled service has been freed.
Nonfinal use emits no end. No probe reads released storage after native deletion.

Duplicate tags, invalid/mismatched FD and sharing with different-case, untracked
or untagged ancestry cause sticky lost diagnostic coverage. Original selection,
bounded retry, connect failure, reference count, return/call order and errno remain.
A binding record is not a successful native open/close syscall or event registration;
original listening is void and can fail while preserving a selected FD. This slice
records that binding without claiming the socket is ready or any packet was sent.

## Portable checks

The [generator](../../tools/native/udp-socket-patch.py) validates all six preimages
before constructing anything; `--check` reproduces patch, manifest and bounded
[public postimage excerpts](../../tools/native/udp-socket-context.h), read-only.
Excerpt SHA-256 `52b7d027bd5d0b8ee30f113e585b656cad74e4931370f510ede27aaf9061bb66`.
The original NLnet Labs BSD notice remains, with trailing-whitespace normalization
only. Excerpts never become native build inputs. Actual patched helper/core additions
are extracted from the patch for portable compilation.

Eleven behavioral tests compile actual patched `select_ifport`, `portcomm_loweruse`
and full `outside_network_delete` bodies with strict C99 optimization/warnings as
errors. Port/interface/pending structures are excerpted; communication-point and
surrounding network/library/service types are modeled, not native ABI evidence.
Both explicit port randomization and `DISABLE_EXPLICIT_PORT_RANDOMISATION` branches
run. Hooks exercise a small fixture-only retry bound of three; the native macro and
original behavior remain unchanged. Unrelated shutdown callbacks are fail-fast stubs
and their pending/service/TCP lifecycle is not accepted by these socket tests.

Independent complete 128-byte vectors check actual FD zero, open/final-close,
same-case sharing, same-object/FD reuse, nested callback parent, cleanup with an
actually freed modeled service, event-listening failure, transient port-in-use
retries and active IPv4/IPv6 plus untagged unused shutdown. Self-tests retain
absent/off/untagged zero work, unreadable disabled metadata, no family, selection
exhaustion, unrecoverable/in-use socket failures, connect rejection, duplicate and
mismatched/invalid tags, ambiguous/untracked sharing, identity wrap and clock/trace
faults. After diagnostic faults, native cleanup still executes and summary live
counts honestly remain nonzero.

Explicit Go tests independently admit every complete postimage, read back original
bytes unchanged and reject final-preimage drift without partial output. Default
source tests skip when public preimages are absent; explicit checks must pass
separately. Host equality is not native installed-key/source-copy authentication.

```sh
NOMVIUM_SERVICE_SOURCE=/path/to/reviewed/usr.sbin/unbound \
  sh tools/go.sh test -count=1 -v -run 'Test(Service|InitialTimer|PendingLifetime|ResponseTimer|SocketBinding)Foundation' ./tools/research-patch
python3 tools/native/udp-socket-patch.py --check /path/to/reviewed/usr.sbin/unbound
python3 tools/native/udp-response-patch.py --check /path/to/reviewed/usr.sbin/unbound
python3 tools/native/udp-pending-patch.py --check /path/to/reviewed/usr.sbin/unbound
python3 tools/native/udp-initial-timer-patch.py --check /path/to/reviewed/usr.sbin/unbound
python3 tools/native/udp-service-patch.py --check /path/to/reviewed/usr.sbin/unbound
sh tools/go.sh test -race -count=1 ./tools/research-patch
sh tools/go.sh test -run '^$' -fuzz '^FuzzPatch$' -fuzztime=3s -parallel=2 ./tools/research-patch
make verify
```

New helpers use BSD-3-Clause. Patch-specific whitespace attributes preserve exact
upstream context without exempting added source lines. Removing the cumulative
research diff restores unchanged private-build source control. Refresh requires new
identity review and affected qualification. No native build input, wrapper/whitelist
change, installed source/build patch or runtime dependency is adopted.

## Remaining acceptance

Send/reply/service-action/full graph placement, native diagnostic compilation,
actual syscall/event timing, source/build/confinement/matched controls, collector
raw trace/summary/packet authentication and full matrix stay open. Socket records
cannot prove successful sends/reads or matching wire bytes. #55 owns remaining
placement/build, #56 collection and #57 matrix; M1/backend/performance/soak, historical
failures and personal use remain open. No native runtime support or fix is established.

## Working failures retained

The first strict portable compile failed because a fixture function named `shutdown`
collided with the system socket declaration; it was renamed `shutdown_fixture`.
The next working run executed nine tests but failed shared-use/selftest paths at the
original `outnet->unused_fds` assertion: the modeled pool needed a second unused
communication point. The fixture pool was corrected; native source control flow and
research patch bytes did not change for either correction. These are failed working
runs, not passing signed-candidate evidence. Original ignored local log identities:

| Working run | SHA-256 |
| --- | --- |
| socket-working-tests.log | `404cffafecf2a2d2ef4b29c38920202bca2cfea4aee8fd967163b07a709a9026` |
| socket-working-tests-corrected.log | `319d3b41f42778762ae257280ad9e53da519222e0efcdef9c78214a29644d830` |

## Signed implementation receipt

Clean executed implementation `45a19dbbcb93bd20dad41aafcc56b2526c6bc619`, tree `699bae88bcb50458e6ef190fb6431cbf96026213`,
resolved base `ffb7ba846f031f518703f49976205928eea2b4cd`, intended Conventional Commit PR title
`test(dns): add outgoing UDP socket binding placements`. Fresh verification started
`2026-10-11T17:03:59.433582+00:00` on macOS/arm64, Python 3.14.7, Go 1.27.1.
Trusted SSH ED25519 signature and matching author DCO were verified separately.

- Clean `make verify` passed repository/link/license/action checks, ShellCheck,
  235 Python tests, Gitleaks, Go format/vet/tests/builds and OpenBSD/amd64 tooling
  cross-builds. Cross-builds establish no native resolver support.
- Eleven explicit service/initial/pending/response/socket foundation tests passed
  without skips. All five generators reproduced exact artifacts/excerpts; original
  pinned source bytes, earlier partial artifacts and the core remained unchanged.
- Checker race passed; `FuzzPatch -fuzztime=3s -parallel=2` completed 89,854
  executions within its bounded budget. Bounded fuzz is not exhaustive proof.
- ASan/UBSan strict compilation passed; ten explicit-randomization and nine
  disabled-randomization modes passed without diagnostics: selftest, single, reuse,
  retired, event-failure, shutdown, nested, retry, zero; explicit additionally shared.
  Actual patched selection/last-use/full shutdown bodies were generator-bound;
  helper/core code was extracted from the patch, with modeled surrounding types.
- Every child completed; temporary compilation/source/executables were removed.
  HEAD remained unchanged and checkout clean after verification.

Ignored source-bound local log SHA-256 identities:

| Check | SHA-256 |
| --- | --- |
| verify | `444ef75aaf3cb99044cb3f511fcf5df7542bdd566afd3deb78f9b8c725c2ae4d` |
| source | `2462a1283cd503a4d24db74a309d262c20b9e4a662a3b9e6ec359f8a08af3df5` |
| sanitizers | `b221bd0ecce2838def62d019050a655a4c16314b31a8646cae602104947a8512` |
| race | `0a3db35f6501bf8661876092fa3d2aab9bb89e78515029f49c9781cb34de0041` |
| fuzz | `f46547b4f20edf15bbe95a7ff9b46ba63b71dec25c42413668ea343ef2253cf7` |

A later docs-only receipt commit does not change the executed implementation. The
PR records exact final head/tree/base/title and fresh clean full verification.
No native diagnostic resolver was built/run; no actual trace/packet/timing or full
graph/matrix was collected. Earlier native receipts retain their original candidates
and limitations. No broader gate or personal-use acceptance is satisfied.
