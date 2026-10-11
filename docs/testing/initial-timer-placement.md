# Initial timer research placement

[#93](https://github.com/gonz0w/nomvium/issues/93) extends the merged
[service foundation](service-probe-placement.md), under the
[scoped Test Design](../milestones/M1/INITIAL-TIMER-TDD.md) and
[complete EDD](../milestones/M1/UDP-PROBE-EDD.md). This is portable source-placement
evidence. No diagnostic resolver was compiled or run natively.

## Reviewed cumulative source

The [cumulative six-target patch](../../tools/research-patch/fixtures/udp-initial-timer.patch)
has SHA-256 `e58c541eeffe37de450d0067a79047ac58e3e020ad7aaf0056211c97def91b18`.
Its [manifest](../../tools/research-patch/fixtures/udp-initial-timer.json) supplies
the same six original preimages and independently reviewed postimages. The
[compiled-in plan](../../tools/research-patch/initial_timer.go) does not trust a
caller-supplied manifest. The original service-only artifact/plan remain intact;
this cumulative candidate replaces it only for subsequent research preparation.
The emitter core remains byte-identical to the original standalone native receipt,
SHA-256 `8aa79dda6c821ec3c8c34c049d4e734f7e44a657310eb6412c091aedcc94bb9e`.
That receipt does not qualify these new placements.

The initial timer is tagged only after its native allocation and service creation
succeed. Original `calloc` zeroes its added value metadata; the existing first
derived pointer and internal super-structure layout are preserved. Original
add/delete calls still run once and in order, even when probes fail. Each tagged
arm receives the next generation; the requested initial duration must be zero.
Actual library return values are emitted before original error logging. A failed
add still sets the original internal enabled flag; re-arm and delete still call
the original cancellation path. Diagnostic library failures remain failed coverage.

Dispatch saves event bits and complete metadata before invoking the original
whitelisted callback. Non-timeout rejection remains a separate event pair without
calling the callback or updating the original enabled flag. Initial query callback
entry/return nest under the dispatch; normal send, no interested callback and send
failure retain their original flow. Timer retirement follows event cleanup and
precedes its free and service retirement. Returns read only copied tickets, even
after timer/service deletion and reuse; no released query region is consulted.

## Portable source and behavior checks

The [development generator](../../tools/native/udp-initial-timer-patch.py) reads
all six pinned sources before constructing artifacts. `--check` writes nothing
and independently reproduces the cumulative patch, manifest and bounded public
[timer/callback source excerpt](../../tools/native/udp-initial-timer-context.h).
The excerpt retains the original NLnet Labs BSD notice and is a test input only;
it adds no native file/build rule. Its SHA-256 is
`b8c0275f65c171b57f13ec71b60c6e360637de11b0bcfff77eea5ae88d648ace`.
The actual core/helper additions are extracted from the reviewed patch for fixture
compilation, with strict C99 `-O2 -Wall -Wextra -Werror`. Original timer functions
and the initial callback body execute with injected library/allocation/clock/trace
hooks. These are public source excerpts, not a complete native daemon build.

Seven new behavioral tests independently check full 128-byte payloads, sequence,
arm generation, parent nesting, actual returns and zero reserved/absent fields.
They exercise normal send, no-callback deletion, send-failure deletion, same-address
timer reuse during dispatch, non-timeout rejection, failed add/delete and implicit
re-arm cancellation. Constructor allocation/event failures, never-armed deletion,
disabled/untagged zero work, unreadable disabled metadata, generation overflow,
unexpected duration and sticky clock/trace faults are covered. Original operations
and errno remain observable; a sticky failure retains honest nonzero diagnostic
live counts after native storage cleanup rather than inventing passing coverage.

The separate opt-in Go test applies every complete cumulative output through the
exact checker, reads back unchanged originals and rejects final-preimage drift
without partial admission. Default tests skip this source-dependent check if the
public preimages are absent. The explicit pinned-source and generator checks must
pass separately. Public host reconstruction establishes portable equality only;
native installed-key authentication and owned full-source copying remain required.

```sh
NOMVIUM_SERVICE_SOURCE=/path/to/reviewed/usr.sbin/unbound \
  sh tools/go.sh test -count=1 -v -run 'Test(Service|InitialTimer)Foundation' ./tools/research-patch
python3 tools/native/udp-initial-timer-patch.py --check /path/to/reviewed/usr.sbin/unbound
python3 tools/native/udp-service-patch.py --check /path/to/reviewed/usr.sbin/unbound
sh tools/go.sh test -race -count=1 ./tools/research-patch
sh tools/go.sh test -run '^$' -fuzz '^FuzzPatch$' -fuzztime=3s -parallel=2 ./tools/research-patch
make verify
```

The patch-specific Git whitespace attribute preserves exact original context;
new source lines retain normal whitespace checks. New research code is BSD-3-Clause.
Removing the cumulative patch restores the unchanged private-build control; source
updates require fresh identity review and affected qualification.

## Remaining acceptance

Response/delay timers, pending/send/socket/reply identities and service-action
probes are absent. No full lifetime graph, event-library timing, native emission,
collector/raw-trace/summary authentication or matched DNS outcome is qualified.
This candidate must not be installed or used for the complete matrix. #55 retains
complete placement and matched native build/controls, #56 collection and #57 the
matrix. Original failures, backend/M1/performance/soak and personal use stay open.

## Candidate-specific portable receipt

On 2026-10-11T01:24:35Z, clean signed source
`be5b28fe56b198b780887ec93546baa50e7910e5`, tree
`9959fb61fcc3b1a6621fbab83d65d47aefb82f70`, base
`a8410ee7b2ba57a298edcb07b262ee80c03511ae` passed `make verify`: 206 Python tests,
Go formatting/vet/tests, secret/policy/link/ShellCheck checks and OpenBSD
cross-builds. Both explicit initial-timer foundation tests and all three earlier
service foundation tests passed against the pinned public sources. Both independent
generator checks reproduced their artifacts; original source bytes remained
unchanged. The checker race suite passed; bounded two-worker patch-parser fuzzing
completed 56,917 executions without failure.

All seven actual patched-function fixture modes passed host AddressSanitizer and
UndefinedBehaviorSanitizer with strict warnings and frame pointers: self-test,
normal send, no-callback deletion, send-failure deletion, re-arm, non-timeout
rejection and exact-storage reuse. Children completed and temporary source/
executables were removed. HEAD remained unchanged and clean. Trusted SSH signature
and author DCO were checked separately. No native resolver was compiled or run;
the earlier native core/source-copy receipts retain their original candidates.

Local ignored logs are retained with these SHA-256 identities:

| Receipt | SHA-256 |
|---|---|
| `verify-code.log` | `9e3a35b502a97ecfe425378433e0f0b383a67e8982bb39896a6123dc3de7df69` |
| `source-code.log` | `1be37b71663c39598997747d85e5c7c9b41ee7558bdf4eb6da6245b68f61751c` |
| `race-code.log` | `8a83d83db077d59e483bb4351ad58829ae37a0e02174c4fa7a4e04ed155bae00` |
| `fuzz-code.log` | `fe11c1b6eb009c53eb3a46f1139468ac38b54b8ad4ac4cad1193d58cad8d1cfe` |
| `sanitizers-code.log` | `5d921653aac445549135698f0b46924988107e815de36c9384f7643a0d46c965` |

Working-tree checks also passed but are not a substitute for this clean-source
receipt. No failed/skipped native or historical result is replaced. This
documentation-only receipt addition does not rebind the executed source candidate;
the final PR head requires fresh clean `make verify` and signature/DCO verification.
