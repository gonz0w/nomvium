# Outgoing UDP reply lookup research placement

[#103](https://github.com/gonz0w/nomvium/issues/103) extends the merged
[send component](send-boundary-placement.md) under the
[scoped Test Design](../milestones/M1/REPLY-LOOKUP-TDD.md),
[probe EDD](../milestones/M1/UDP-PROBE-EDD.md) and
[complete Test Design](../milestones/M1/UDP-PROBE-TDD.md).
PROBE-03–PROBE-08 apply to this portable lookup component only. No native
instrumented resolver is built/run; prior native receipts retain their candidates.

## Source and behavior

The [cumulative six-target patch](../../tools/research-patch/fixtures/udp-reply.patch)
has SHA-256 `4a42eee7d306b94c4be9e4a820ed441171b8c7eaee80b11476495f5f3f94ecf2`.
The [manifest](../../tools/research-patch/fixtures/udp-reply.json) retains original
preimages and complete postimages; the [Go plan](../../tools/research-patch/reply.go)
uses independent reviewed constants. All six earlier partial artifacts/generators/
plans remain unchanged, along with core SHA-256
`8aa79dda6c821ec3c8c34c049d4e734f7e44a657310eb6412c091aedcc94bb9e`.
Only outside_network.c, netevent.c and netevent.h postimages change from the send
component. No native source/build input or installed software changes.

At `outnet_udp_cb` entry copy a tagged receiving binding's actual FD, socket
case/generation and parent callback, and allocate a new receive ID from the common
identity namespace. It is an observation, not a live object or successful read.
Emit event 9 at the actual branch: reason 2 receive error; 3 short buffer; 4 no
ID/address match; 5 wrong communication point; 6 accepted pending match. Only
matched outcomes copy pending service/ID/attempt/case. Rejected unmatched records
never borrow pending ancestry. Buffer length uses original limit; error branches
access no buffer/header, and short buffers have absent DNS ID. DNS ID zero is valid.

The helper bounds lengths to 65,535 and IDs to 65,535. Invalid/mixed tags, case/FD
mismatch and errors outside the pinned -5..-1 enum range cause sticky lost coverage
while original native behavior continues. Untracked traffic allocates/emits nothing;
a tracked pending found on an untracked receiving binding loses diagnostic coverage.
Probes preserve errno and never retain input pointers or run after interested or
threshold callbacks. They do not change cancellation, native tree removal, callbacks,
unwanted counters/threshold reset, last-use socket release or queue promotion.

Accepted replies cancel before removing the tree key and delivering the callback.
Deletion later cancels the same timer again unconditionally, even though its enabled
flag is already cleared. A callback may free service state or create a new pending
attempt; copied ancestry survives, while original objects still needed by the caller
remain allocated. An explicit shared socket ends only after the retry's final use;
disabled randomization selects another socket. No reply callback frame, service
retry action or full packet join is implemented by this lookup slice.

## Portable checks

The [generator](../../tools/native/udp-reply-patch.py) validates all six original
preimages before constructing anything; `--check` reproduces patch/manifest and
[bounded public postimage excerpts](../../tools/native/udp-reply-context.h), SHA-256
`b4101a25e679125f8f9af0f066de265531dc24e36fb614bed3387811ece6a5d2`.
Original NLnet Labs BSD notices remain; only trailing whitespace is normalized.
Excerpts are never native build inputs. Helper/core additions compile from the
actual diff, not a separate trusted helper copy.

Thirteen behavioral tests compile actual patched ID/port/send, pending comparison/
constructor/destructor, outgoing reply callback, waiting-list promotion and timer
operation/dispatch bodies in both port modes, with strict C99 optimization and
warnings as errors. Port/pending/timer structures are excerpted. Surrounding network,
communication point, service, buffer, red-black tree and address/library interfaces
are modeled. The bounded two-key lookup invokes the actual `pending_cmp`; address
comparison is an injected bounded byte comparator, not native socket/address ABI.
Fixture retry limits remain three without changing native macros. Expiry is a
fail-fast stub and threshold/interested callback internals are injected hooks.

Independent complete 128-byte vectors cover accepted/uninterested replies, wrong
ID/address/point, errors -1/-5 with a null buffer, empty/11-byte packets, IPv4/IPv6,
FD/DNS ID zero, 65,535-byte length, repeated wrong-then-accepted receive identities,
threshold action/reset, nested callback parents, service freeing and callback retry
with fresh pending/attempt and shared/new socket behavior. Native cancellation,
lookup calls, counters and return/errno are checked independently. A direct helper
snapshot survives binding metadata overwrite/free and preserves maximum DNS ID.

Self-tests retain absent/off/untagged zero work, unreadable disabled inputs, invalid
FD/case/pending ancestry, ID/length/error bounds, mismatched tags and receive-ID wrap.
Actual accepted paths continue under oversized diagnostic length, clock/trace faults
and identity wrap. Actual rejected paths continue under positive native error and
clock/trace faults; their original outcomes/counters remain. Lost coverage leaves
honest nonzero summary live counts. No failed helper outcome changes a native branch.

Explicit Go source tests independently admit all complete postimages, retain original
bytes and reject final-preimage drift without partial output. Default source tests
skip without public preimages; explicit runs must pass separately. Host equality
cannot establish native installed-key source authentication.

```sh
NOMVIUM_SERVICE_SOURCE=/path/to/reviewed/usr.sbin/unbound \
  sh tools/go.sh test -count=1 -v -run 'Test(Service|InitialTimer|PendingLifetime|ResponseTimer|SocketBinding|SendBoundary|ReplyLookup)Foundation' ./tools/research-patch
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

New helpers use BSD-3-Clause. Patch-specific whitespace attributes preserve exact
upstream context; added lines are checked separately. Removal restores unchanged
private-build source control. Refresh requires reviewed identities and affected
qualification. No dependency, wrapper/whitelist or production patch is adopted.

## Working failure retained

The first behavioral run executed thirteen tests with seven failures: the fixture
incorrectly expected one cancellation and close errno after an accepted reply.
Original timer deletion unconditionally cancels again, leaving the injected second
cancellation errno. Expected call count, complete payload vectors and errno were
corrected; original resolver control flow and patch bytes did not change. The failed
working run remains failed, separately from signed-candidate evidence. Ignored local
log `reply-working-tests.log` SHA-256: `483a76ce92c2910cc2fbb494de49c83e7ad551cacca64fdc0214de4201ad5c98`.

## Remaining acceptance

Service callbacks/actions/full graph, native diagnostic compilation, actual syscall/
read/event timing, raw-trace/summary/packet authentication and matched controls/matrix
remain open in #55/#56/#57. Native ABI, M1/backend adoption, earlier DNSSEC/continuity
failures, performance/soak and personal use remain unaccepted. Prior failed/skipped
reports preserve original candidates and limitations; no runtime fix is established.

## Signed implementation receipt

Clean executed implementation `61ae48e67b310c752331077e351372b0e2b43bae`, tree `7b43eb5a1c67931a890a35ac7f674ab58fe1233a`,
resolved base `71af7a27842cb54f9978eaf5c0323b525049e092`, intended Conventional Commit PR title
`test(dns): add outgoing UDP reply lookup placements`. Fresh verification began
`2026-10-11T18:45:26.554149+00:00` on macOS/arm64, Python 3.14.7, Go 1.27.1.
Trusted SSH ED25519 signature and matching author DCO are verified separately.

- Clean `make verify` passed repository/link/license/action checks, ShellCheck,
  259 Python tests, Gitleaks, Go format/vet/tests/builds and OpenBSD/amd64 tooling
  cross-builds. Cross-builds establish no native resolver support.
- Fifteen explicit foundation tests passed without skips; all seven generators
  reproduced exact artifacts/excerpts. All 413 original source files and modes
  remained unchanged, along with six prior artifacts/generators and emitter core.
  Complete postimages differ from the send component in only three reviewed files.
- Checker race passed; bounded `FuzzPatch -fuzztime=3s -parallel=2` completed
  188,851 executions. This is not exhaustive proof.
- Strict ASan/UBSan compilation and all nineteen modes in each port configuration
  passed without diagnostics: selftest, accepted, wrong-id, wrong-address, empty,
  short, error, error-min, ipv6, nested, no-interest, freed-service, retry, wrong-point,
  max-length, threshold, fd-zero, wrong-then-accepted and saved. Source excerpts
  are generator-bound and helper/core code is extracted from the patch; tree,
  address and surrounding interfaces remain modeled.
- Every child completed; temporary compilation/source/executables were removed.
  HEAD remained unchanged and checkout clean after verification.

Ignored source-bound local log SHA-256 identities:

| Check | SHA-256 |
| --- | --- |
| verify | `4e95b524478bde7224f35ecf17ac11c9733ee6427e855810b9dd978f425e26e0` |
| source | `596653c2d7ec2b16accd57ab977b28f49864f59165114171e79bcd1799695095` |
| sanitizers | `4ef4fc58b36e9158f7167f7136bea02d862aa62713574b638dcc74de1ea6eaca` |
| race | `3b11138c25d5d091ad97eb6440c416e3ce7967d0a83ceb6322fcf91beec2df37` |
| fuzz | `d1aa78bd339c8e25d9c4f36678c91003a94df7808071467406d4a2e1a61125e0` |

The later docs-only receipt commit leaves the executed implementation unchanged.
The PR records final head/tree/base/title and fresh clean full verification. The
original failed working fixture run remains separately identified above. No native
diagnostic resolver, actual syscall/read/event timing, trace/packet correlation or
full graph/matrix was collected. Earlier failed/skipped evidence retains original
candidates and limits. No broader gate, runtime support, stability or personal-use
acceptance is established.
