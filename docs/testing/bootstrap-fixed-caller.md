# Fixed bootstrap qualification caller

Scoped research outcome [#163](https://github.com/gonz0w/nomvium/issues/163), under
#55 and broader #22. Requirements: LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03,
PROBE-08, M1-01 and M1-09. Read the merged
[bootstrap Test Design](../milestones/M1/NATIVE-COMPILER-BOOTSTRAP-TDD.md),
[constructor packet](../milestones/M1/NATIVE-STOP-CONSTRUCTOR-TDD.md) and
[event owner](bootstrap-event-owner.md).

This batch connects fixed self-child actions, held route guards, preparation
reservation and owner orchestration. Supporting tests, documentation, evidence
and [review-batch guidance](../engineering/github-workflow.md#review-batches)
travel in one PR. It supplies no compiler Exec vector, C-owner qualification,
quarantined build, artifact admission or native result. The parent caller remains
internal; no management handler or operator command launches qualification jobs.

## Fixed child and orchestration

The research executable recognizes only `--bootstrap-self-child` followed by one
fixed selector: zero, seventeen, alias256, negative, large, signal or pending.
Unknown/extra vectors fail. On OpenBSD/amd64, before stopping itself the child
checks the exact clean environment, private current directory, three distinct
fresh fixed regular file routes, owner/mode/link/access/inheritance flags and its
private process group/session. The sole parent owns stop/registration/authorization
and resume. After the barrier, the selector only exits with a fixed value,
signals itself or remains pending. It cannot select a compiler, arbitrary command,
PID, signal, file path or numeric exit value. Other platforms reject this research
entry. There is no shell, cgo, unsafe trampoline or new dependency.

The internal native parent always chooses the fixed executable/selector vector
and existing native queue profile. It checks trusted proof, held routes, context
and preparation reservation before allocating a queue, then repeats the ordinary
guards inside the owner. It performs launch, prepare, authorize, resume,
non-reaping observation and cleanup as one operation. A nonnil owner is always
cleaned after failed birth/post-launch checks. No background waiter or compiler
runs. The test-only adapter reexecutes the Go test binary and uses Darwin's distinct
queue profile; it does not execute the OpenBSD child profile or establish native
support. The wrapper retains the complete event-owner receipt and joined caller
failures. An intentionally nonzero/signal mode can provide ownership observations;
that is not compiler success. The caller rejects a terminal encoding inconsistent
with the fixed selector, including an unexpected pending-arm exit, and retains
raw data. The explicit low-eight-bit comparison (not Go BSD ExitStatus, which retains
upper encoded bits) cannot recover a full signed exit or
distinguish the zero/256 alias. EncodedZero remains provisional only.

Copied diagnostic records must also be internally consistent before the inventory
advances: private PID/group/session, the exact narrow SIGSTOP observation, stop,
registration, resume, event, attempted/sent group kill, reap and absence facts must
all be present, without lost ownership or a retained owner failure. The event must
bind to that PID/token. Check its signed/unsigned 32-bit representation window
before conversion and compare the original raw event/reap value; values outside
that window must not alias a matching status through truncation. EncodedZero must
agree with the completed owner's raw-zero fact. A retained owner error still fails
when an adapter returns nil, preserving its text and the original record rather
than inventing a typed errno from text. Consistency checks cannot authenticate
records, reconstruct chronology or qualify installed queue flags/ABI/provenance.
Native observations and the trusted caller remain separate prerequisites.

The later [typed Go qualification comparison](native-bootstrap-runtime.md#typed-go-qualification-comparison-and-inventory)
adds exact original-history/queue/raw/bound checking and a separate fixed inventory.
Its expected pending comparison preserves the owner failure and does not relax
this ordinary diagnostic checker or establish native authority.

## Routes and trust

The caller receives a separately authenticated expected executable SHA-256 and
bounded trusted proof, resume authorization and reservation callbacks. Canonical
absolute executable/root routes reject symlinks at construction. Extra held
executable/root references are caller-owned; FD0/1/2 remain the enclosing owner's
responsibility and are passed explicitly to StartProcess.

Before/after ordinary transitions the caller checks actual held-versus-path
inode identity, private root ownership/mode, executable content digest and no
write-by-group/other or special privilege bits, single links, three distinct fresh
0600 files, access flags and parent close-on-exec flags. Input is empty/read-only;
output/error are read-write and each capped at 64 KiB. Executable digest reads are
bounded by 64 MiB and use 128 KiB `ReadAt` chunks without moving held offsets.
Original preparation/context/proof guards bracket each metadata/read operation;
failed reads keep both I/O and simultaneous guard errors and return no digest.
Immutable executable/stdin metadata includes original group and change time.
Output/error retain private ownership/access/caps while legitimate growth is
allowed. The fixed namespace and all original routes receive final metadata checks
after later hashes. Constructor work consumes the original preparation window;
failed construction closes its extra references while preserving borrowed files.
Launch routes, digest values, proof/authorization/reservation callbacks and held
FD0/1/2 are frozen before the invocation's first external proof callback.
Replaced root/executable/output, changed input, extra links, closed files, changed
permissions/inheritance or exceeded caps prevent new work. These are fixed
qualification-file limits within existing research ceilings, not new compiler
or collector capacities. Guard checks observe files; they cannot prevent a writer
from exceeding a cap between observations.

Hash equality authenticates only the expected bytes supplied by the trusted caller.
It does not manufacture release/patch/header/kernel/toolchain authenticity. Installed
queue/Go ABI/stop/raw status, complete runtime FD/thread/process/profile and descendant
behavior remain separately unqualified. No generic hash manifest, wire receipt or
future compiler API is introduced. The enclave must exclude untrusted concurrent
writers, root actors and external reapers. Route checks do not promise continuous
protection from races by an actor with the same authority. Proof/authorization/clock
callbacks must be bounded, trusted and free of independent waiters.

Cleanup uses a separate positive reservation callback after ordinary route, budget
or context failure, so drift does not strand a still-reserved owned child. It cannot
restore lost ownership. The existing owner checks original group/session and sole
wait, attempts group kill before terminal reap and independently proves absence.
A failed signal stays failed even if later reap/absence succeeds. Darwin zombie
EPERM observations remain failures, not an OpenBSD exception. Unproven ownership,
reap or containment requires independent VM teardown; this batch provides no VM
owner or permission to mutate a former child/group after reap.

## Preparation and failure boundaries

The ordered diagnostic extension is scoped by
[#165](https://github.com/gonz0w/nomvium/issues/165), following merged #163/#161.

A serial reservation uses the existing 120-second preparation allocation. Every
qualification job must have at least 47 seconds remaining before birth, covering
the complete existing execution/cleanup allowance; it consumes actual elapsed
time rather than silently extending the phase. At most seven self-child jobs may
start, matching the fixed selector inventory. Repeats also consume that inventory;
this is a cap, not a receipt that every selector ran. Execution retains the event
owner's 30-second/3,000-poll bound and independent bounded cleanup. Monotonic zero,
rollback, expiration, concurrent jobs or insufficient remaining time fail.

The internal diagnostic inventory orders zero, seventeen, alias256, negative,
large, signal and pending against one fresh preparation. Used/active/expired
preparation is rejected, and the caller lock spans the whole sequence so another
run, inventory or close cannot interleave. Each fixed item retains whether its
caller was attempted, its copied owner history and its unchanged error; attempted
does not imply queue allocation or child birth. The first failure/cancellation
stops all later calls without retry. Their items remain explicitly unattempted.
History is copied before another callback can reuse storage and again on snapshot.
Late cancellation retains raw cleanup facts but fails the item. Pending stays
last and failed, including an unexpected terminal outcome; no special expected
failure becomes success. This diagnostic record contains no accepted/qualified
bit or admission token, and is not complete native qualification. The enclosing
authenticated native driver and its acceptance policy remain unfinished.

The budget object covers this qualification subset only. It does not reserve C
qualification/compile/ABI/constructor work, all preparation source transfers or
the guest/VM/eight-arm inventories. A future enclosing driver must reserve them
within the reviewed allocations before starting. None may borrow the arm reserve,
invent retries or widen phase deadlines. Synchronous callbacks/file reads/syscalls
are checked before/after but cannot be forcibly cancelled; independent VM bounds
remain essential. Cancellation inside launch proof prevents birth. Late failures
retain raw owner facts while the caller fails; they never confer admission.

## Evidence and remaining acceptance

Behavioral tests cover fixed terminal action order, unknown/incomplete/denied stop,
serial reservation/full cleanup allowance/expiration/job cap, real filesystem
replacement/content/link/mode/access/inheritance/closed-FD/cap drift, initial
symlink/nonfresh/missing inputs, digest offset independence, prebirth cancellation
and reentrant caller rejection. Ordered diagnostic tests reject reused preparation,
preflight proof/cancellation/route failure before queue allocation, unexpected
encodings/missing reap/pending completion, interleaved callers and callback history
reuse. A real denied Darwin inventory child is reaped and independently absent;
all later selectors remain unattempted. Real disposable Darwin children demonstrate an
empty output before authorization, fixed status/signal/alias observations,
registration/resume/event/reap agreement and independent PID/group absence.
Denied proof/authorization, stopped-route replacement, expired reservation and
pending interruption preserve failed results and cleanup. They are host receipts.

Diagnostic integrity regressions return incomplete/contradictory owner records
with a nil adapter error and prove cutoff at that item with no later calls. They
retain the unmodified bad receipt and owner error text. Wide signed/unsigned event
aliases, foreign identity/token, missing/denied phases and contradictory provisional
zero are rejected; valid signed/unsigned negative encoded representations are
preserved without recovering a full signed exit value.

Required clean candidate evidence: full make verify, full-range contributor SSH
signature/author DCO checks, focused behavioral/host tests, relevant race and
OpenBSD/amd64 test cross-build. No new parser/wire input exists; new parser fuzz is
inapplicable. Cross-build compiles the native child and fixed parent, not installed
ABI, private namespace or native cleanup behavior. No native execution, compiler,
artifact, browser/performance/security/recovery/release acceptance is claimed.
Preserve historical failures/skips, EOF/25/460 SERVFAIL and broader #55/#22 gates.

## Clean candidate receipt

Executed signed candidate `6d685ae1783b876433d20b73479302ae6d9202e6`, tree `e27fc7d336a79e8a2c060be1b7161ebaf606b9d7`, resolved main base
`31120e660b059c67d4cf8ffd30de48ab7e45db9f`; title `feat(lab): integrate fixed bootstrap qualification caller`. Checks ran from `2026-10-13T03:48:05.089034+00:00` through
`2026-10-13T03:49:15.336475+00:00` UTC on `Darwin 27.0.0 arm64`, `go version go1.27.1 darwin/arm64`. Relevant race receipt binds
to the same candidate and all 13 implementation/test input hashes.

Full-range contributor SSH signatures and matching author DCO passed separately.
Clean make verify passed repository content/license/links/pins, ShellCheck/Gitleaks,
305 Python tests, Go fmt/vet/tests and configured OpenBSD builds. All 177 focused
test/subtest entries passed without failure/skip. Relevant bootstrap/stopped-child
race passed. Additional CGO-disabled OpenBSD/amd64 test binary cross-build passed,
SHA-256 `1ff67c2da59f724e139a3e6e32f1d7ab64555506164fc19a8da9ae5701b2349e`; the native binary was not executed.

The first signed batch `7bd24296238693a56fef1bc0abbc215dfc6028eb` separately passed full verify, 166 focused
entries, relevant race and test cross-build; it predates encoded-mode comparison.
The subsequent signed `7989428d1515f8adccd5f037cf9535cc0c8f8e37` failed negative/large
synthetic wide-encoding cases in its working, full repository and race checks.
Pinned Go BSD ExitStatus returns the upper encoded bits rather than masking eight
bits. The corrected explicit low-eight-bit comparison retains every original raw
value and makes no full signed-status claim. All current results above were rerun
on corrected bytes; failed originals remain individually identified below.

| Corrected clean check log | SHA-256 |
| --- | --- |
| `signature-6d685ae1783b876433d20b73479302ae6d9202e6` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `signature-7989428d1515f8adccd5f037cf9535cc0c8f8e37` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `signature-7bd24296238693a56fef1bc0abbc215dfc6028eb` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `signature-034637acdb77cdf63e142bfa05ade909b2b10ad8` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `dco` | `32a5d5d7e367fe6e628621a410a1bcd1867d42ca9f2969a458efce73ee86cd1c` |
| `repository` | `684060e251f60ca283b490c58ff5c57e9d883b836d45d23c41a25c751c992bd9` |
| `focused` | `52ef444f1a1993f9575d2fe30f91cac2c96bee1ab7d70a87bbfb8392f6cf96ff` |
| `openbsd-test-build` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `race` | `e82e8cb4ee921d974347a7a81c209a6c79a81654564a1c593e3ff33a80a0744e` |

Working-source checks are distinct from the clean candidate: runs 1–4 passed
44/56/57/57 entries; run 5 failed the two wide-encoding leaf cases (plus suite/package
failure events); corrected run 6 passed 69 entries. They do not establish native
qualification or replace clean current-source evidence.

| Historical original log | SHA-256 |
| --- | --- |
| `caller-working-1.jsonl` | `6166f9dfd370ff6604a408719eb9032c38b447628f100add62102dde70913fc7` |
| `caller-working-2.jsonl` | `d8baca61df9923cd5ded63c7baaf260566a20680649b1c83278720e0889dc97d` |
| `caller-working-3.jsonl` | `582272004ca43ae2f36a0b36b37289133a464e7f9ecb026a445be079cca4d2d5` |
| `caller-working-4.jsonl` | `47b236c3ae4c5a09825f0f9c357c18fc8eb04a5da2fef91cd806eb2531308c0e` |
| `caller-working-5.jsonl` | `bc2953bff8a2e29ada17cdde5f5171a796b64f5aa23186c967ab58b055711786` |
| `caller-working-6.jsonl` | `0c16a59943a922768dfea552e934891495da9f83df244f748cc9afd19b1dbe0d` |
| `caller-verify-7989428d1515-repository.log` | `6724de73226f5e26274463749846c7640336f8d94169a3080be7070e41eff2a2` |
| `caller-race-7989428d1515-race.log` | `64f5219e70c4508135a9e45b2d2428f631d0eafa3d6a1ba640d9361cabe289c2` |

Canonical PR162 passed GitHub signature verification/matching author DCO and
separate known-public-key GPG verification in an isolated ignored keyring; the
unknown web-of-trust warning remains visible. The preceding policy-only preparation
stopped its freshness check when the maintainer merged PR162, then rebased and
passed fresh checks; it introduced no native result. An ignored evidence-script
syntax error during this batch was corrected before any write/API mutation; it
is not a native/test outcome. All historical failed/skipped/native EOF/SERVFAIL
receipts remain original. No compiler, artifact, native execution or broader gate
acceptance is supplied here.


## Pre-merge preparation receipt for the diagnostic inventory

The diagnostic extension was prepared on the then-open PR164 branch. Its final
freshness guard stopped before publication when the maintainer merged PR164 at
`5e6898933979e837b2040e10fb06d1005d35a89a`. The canonical merge matches the reviewed
tree and passed independent GitHub/known-key GPG signature and author DCO checks.
The original #163 scope is Done; this extension is now the consolidated
[diagnostic inventory outcome #165](https://github.com/gonz0w/nomvium/issues/165).
All initial checks below remain historical, with fresh rebased evidence required.
Executed signed candidate `696739573a1158aef000dc2447157ef636fb3178`, tree `1bae0c3f48213856b5da8acbab99bd5d63f818cb`, main base
`31120e660b059c67d4cf8ffd30de48ab7e45db9f`; title `feat(lab): integrate fixed bootstrap qualification caller`. Checks ran from
`2026-10-13T15:26:08.008808+00:00` through `2026-10-13T15:26:51.618118+00:00` UTC on
`Darwin 27.0.0 arm64`, `go version go1.27.1 darwin/arm64`. Relevant race binds to the same candidate
and all fifteen implementation/test hashes. Earlier receipts above remain historical
and unchanged; they are not substituted for these fresh checks.

Clean make verify passed foundation/license/links/pins, ShellCheck/Gitleaks,
305 Python tests, Go fmt/vet/tests and configured OpenBSD builds. Full-range
contributor SSH signatures and matching author DCO passed separately. All 203
focused test/subtest entries passed without fail/skip. Relevant bootstrap/stopped-child
race passed. CGO-disabled OpenBSD/amd64 test cross-build passed, SHA-256
`a8b8d8010d4cc8da05aa0d9e835302b48329d72f7632fbc25816e167f0112cdc`; the binary was not executed.

Regressions exercise exact fixed order and no retry after each failure point,
explicit attempted/skipped/error records, callback backing reuse and snapshot
copy independence, wrong encoding/missing reap/unexpected pending completion,
late cancellation retaining owner facts, used/active/expired preparation,
preflight denial/cancellation/route drift before queue allocation, exclusion of
interleaved run/inventory/close and released lock/reservation after failure.
The existing post-allocation launch-proof cancellation still closes its queue
without birth. An actual denied Darwin child retains stop/registration/reap/absence,
does not resume, and independently leaves no PID/group; later selectors are
unattempted. This is failed host diagnostic evidence, never native acceptance.

Working-source run 1 passed 201 entries, then run 2 passed 203 after adding
interleaving and real denied-child regressions. Both had no failures/skips. They
remain distinct from clean candidate checks and from the earlier wide-encoding
failures above. Pending is not transformed into positive qualification. The
trusted source/header/kernel/tool/release/patch proof callbacks, native driver,
complete installed ABI/queue/profile/FD/thread/descendant observations, C/compiler
qualification, quarantine/replay/artifact admission and complete VM/guest/preparation
acceptance remain unfinished under #55/#22. No parser/fuzz/native/browser/performance/
product security/recovery/release result is claimed.

| Extension check log | SHA-256 |
| --- | --- |
| `inventory-verify-696739573a11-signature-696739573a1158aef000dc2447157ef636fb3178.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `inventory-verify-696739573a11-signature-0f07bb8e7e49e242ee7fc28eb96660182a4f0e54.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `inventory-verify-696739573a11-signature-6d685ae1783b876433d20b73479302ae6d9202e6.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `inventory-verify-696739573a11-signature-7989428d1515f8adccd5f037cf9535cc0c8f8e37.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `inventory-verify-696739573a11-signature-7bd24296238693a56fef1bc0abbc215dfc6028eb.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `inventory-verify-696739573a11-signature-034637acdb77cdf63e142bfa05ade909b2b10ad8.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `inventory-verify-696739573a11-dco.log` | `16cf6ebc5d0fff6d763f49fcc3b0eae82b3a4f3e06516984156cc9783726fbfb` |
| `inventory-verify-696739573a11-repository.log` | `208cb4e7c1eb40488fc601b2ca58dac438ea586e9955a500f358ca9005ae2169` |
| `inventory-verify-696739573a11-focused.log` | `08add4e2c97987d2f4906a0544d7d957e08e4b1bcf44e13c2f73451aee9d70a1` |
| `inventory-verify-696739573a11-openbsd-test-build.log` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `inventory-race-696739573a11-race.log` | `35f3aacd1996f9dff20223b6b47a486912b0ae71e96f70adeb298e155521adc0` |
| `inventory-working-1.jsonl` | `9d774e09f1f37753346eccfc82fba3cb5660f33fd68d983e51326935904af22a` |
| `inventory-working-2.jsonl` | `1b4c1acdadf4aa272130bf4a1cb0128b704b86a21583e38d486235e5c1d8d5d2` |

| Executed implementation/test input | SHA-256 |
| --- | --- |
| `tools/unbound-build/bootstrap_caller.go` | `72cdef04b3cc07a4b132cc340dd0d588ec6911c536b5eeac8f052f1c0246e51b` |
| `tools/unbound-build/bootstrap_caller_darwin_test.go` | `b8a7137293aee3651e064428701b42a8f40a3e20510ad435ff7d6deb9e76e16b` |
| `tools/unbound-build/bootstrap_caller_test.go` | `bfbd08e8f012c525bed482fd29b347b52db61c64c41e3e5eba5108428b23bfef` |
| `tools/unbound-build/bootstrap_child_openbsd.go` | `73fd6b614ee2dbf15440fd173568109bb9b642d5d0e3a4b7807a2cc4dc1f2d78` |
| `tools/unbound-build/bootstrap_child_other.go` | `63c88f219b0bc3ba921e7a2f10f20c0b1bd43102bee5360b12d37558a89ca1a6` |
| `tools/unbound-build/bootstrap_event.go` | `25a76237e0dfb72fcc2dd1995a6f72ab2a5de2d9e81bc3689b0d7ad1ad731612` |
| `tools/unbound-build/bootstrap_event_test.go` | `0ee6c058fe4832da3303e50cdea666cf6571df07f740b8ec7c2e1c411f2dd5a2` |
| `tools/unbound-build/bootstrap_host_darwin_test.go` | `f077db70b6cafa5eec5f86f1372848c0086f9043ca484b0ea673e452386bbffc` |
| `tools/unbound-build/bootstrap_inventory.go` | `99f54980efd02e3692ade96b3443e47d6cb564c8c18ab30f3db1a7a4f9a196a3` |
| `tools/unbound-build/bootstrap_inventory_test.go` | `d5ffb16808a1aa97636ee70260d1d81bf9d1d828f99d6c2ae16cef41fc0635dd` |
| `tools/unbound-build/bootstrap_queue_bsd.go` | `5f8dfb3925a0f2e504bc09adc09119a839f17c1f642e28951326030bddfbd345` |
| `tools/unbound-build/bootstrap_queue_bsd_test.go` | `b60d3253016391bce0809326f751467b74f66505f4b8f2bc6d7dde00e18cbe1b` |
| `tools/unbound-build/bootstrap_queue_openbsd.go` | `49decbd121839b3b4a38a0d722ae495f33a55d745b8d0de69a137af351540403` |
| `tools/unbound-build/bootstrap_queue_other.go` | `13fbdf4d104d5185386ba2c08fab3b1b0ba710cdb8c1e987d735c59f24f2562c` |
| `tools/unbound-build/main.go` | `88925ddc69014d2a51d8b09250f8ab315d085cb11c8a6fb137550be3236e2f4a` |


## Rebased diagnostic batch receipt

Scoped outcome [#165](https://github.com/gonz0w/nomvium/issues/165) follows merged
#163/#161. Executed signed candidate `40e38bb71743896e79101e871d67075795c35ce9`, tree
`c932631df861e4fd205e914e32267295b5d1ccb8`, verified main base `5e6898933979e837b2040e10fb06d1005d35a89a`;
title `feat(lab): sequence guarded bootstrap diagnostic inventory`. Fresh checks ran from
`2026-10-13T15:30:19.349247+00:00` through `2026-10-13T15:31:01.948640+00:00` UTC on
`Darwin 27.0.0 arm64`, `go version go1.27.1 darwin/arm64`. Relevant race binds to that exact
candidate and all fifteen implementation/test hashes, which match the explicit
input table in the preceding historical preparation receipt. All current checks
were rerun after rebase; historical success is not used as current validation.

Clean make verify passed foundation/license/links/pins, ShellCheck/Gitleaks,
305 Python tests, Go fmt/vet/tests and configured OpenBSD builds. Full-range
contributor SSH signatures and matching author DCO passed separately. All 203
focused test/subtest entries passed without fail/skip; relevant bootstrap/stopped-child
race passed. CGO-disabled OpenBSD/amd64 test cross-build passed, SHA-256
`a8b8d8010d4cc8da05aa0d9e835302b48329d72f7632fbc25816e167f0112cdc`; the binary was not executed.

The pre-merge final freshness check stopped immediately after fetching changed
main, before any final checks or publication. It supplied no final receipt.
The maintainer's canonical PR164 merge exactly matches the previous reviewed tree;
GitHub/known-key local GPG verification and matching author DCO passed separately,
with the key trust warning preserved. Only the extension was moved to that main;
original #163 scope/acceptance was restored to Done, and #165 owns this new bounded
outcome. Native/provenance/profile/compiler/admission and broad #55/#22 criteria
remain unfinished. All earlier failures, skipped results and host limitations
remain original; no native/public/personal-use approval is supplied.

| Fresh rebased check log | SHA-256 |
| --- | --- |
| `inventory-rebased-verify-40e38bb71743-signature-40e38bb71743896e79101e871d67075795c35ce9.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `inventory-rebased-verify-40e38bb71743-signature-0053d8bd51dc2ea7a1b7a0c4d51ded4343eb12b2.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `inventory-rebased-verify-40e38bb71743-signature-6650eba3de3862e9cb9d915faa819c46dca362fb.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `inventory-rebased-verify-40e38bb71743-dco.log` | `e70439a19d6945a0e222a268622e0b65806bcff7f706e7fe797dc3724ec76695` |
| `inventory-rebased-verify-40e38bb71743-repository.log` | `4e70c1adeae3aa6e14bbf3bb1e16930d84928f4fd8395fc7b1a4afca8637b108` |
| `inventory-rebased-verify-40e38bb71743-focused.log` | `b018c45af62c29ecedbe69d6de5318eecc0f141cabb201eb87bfaa9e6c128b16` |
| `inventory-rebased-verify-40e38bb71743-openbsd-test-build.log` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `inventory-rebased-race-40e38bb71743-race.log` | `4cb92424889c091cbf4c0dd76db78a51a32d4c7c44e4f1f1edd27e282e442dc8` |
| `inventory-canonical-merge-verify.log` | `fd53d405c9dc426605cd240035cad373e5ae3c19ae88d6ee34dfb613cde0e8e5` |


## Diagnostic integrity extension receipt

This work extends PR166/#165 in place; no new issue or PR is created.
Executed signed candidate `4a79d24ec2a3ac780c10170ef417b3fac19a43e7`, tree
`91cbe43384ecef6b029e1c8e089a059554e52a87`, main base `5e6898933979e837b2040e10fb06d1005d35a89a`;
title `feat(lab): sequence guarded bootstrap diagnostic inventory`. Fresh checks ran from
`2026-10-13T15:45:27.723046+00:00` through `2026-10-13T15:46:13.231292+00:00` UTC on
`Darwin 27.0.0 arm64`, `go version go1.27.1 darwin/arm64`. Relevant race binds to that exact
candidate and all fifteen implementation/test hashes. Three changed inputs are
listed below; the other twelve match the explicit table in the pre-merge
preparation receipt and the independently checked rebased candidate above.

Clean make verify passed foundation/license/links/pins, ShellCheck/Gitleaks,
305 Python tests, Go fmt/vet/tests and configured OpenBSD builds. Full-range
contributor SSH signatures and matching author DCO passed separately. All 227
focused test/subtest entries passed without fail/skip; relevant bootstrap/stopped-child
race passed. CGO-disabled OpenBSD/amd64 test cross-build passed, SHA-256
`1e517714a7dcee2c33e87e73bbfad85949eedd3b3fc35cf42e12446cb40429fa`; the binary was not executed.

The deliberately red working regression exposed 19 incomplete/contradictory
receipt cases that advanced to a later callback when its adapter returned nil.
Three already-defended leaf cases passed; the suite and package failed. The
original failed JSON log remains unchanged. Corrected working runs 2 and 3 passed
227 entries without fail/skip; run 3 includes the explicit owner error-text
preservation assertion. They remain distinct from clean candidate evidence.

The correction requires complete private identity/stop/event/kill/reap/absence
facts, no lost ownership/retained failure, bound event PID/token, checked raw width
before conversion and coherent provisional-zero data. Rejection keeps the original
bad receipt and halts later callbacks without retry. Signed/unsigned negative raw
representations remain lossless. This is consistency validation, not chronology,
source/queue/provenance authentication or full signed exit recovery. No native
execution, compiler/admission, constructor or broad #55/#22 acceptance is supplied.
All earlier failed/skipped EOF/SERVFAIL and host cleanup limitations remain original.

| Integrity check log | SHA-256 |
| --- | --- |
| `diagnostic-integrity-verify-4a79d24ec2a3-signature-4a79d24ec2a3ac780c10170ef417b3fac19a43e7.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `diagnostic-integrity-verify-4a79d24ec2a3-signature-7efd99c669d568984078f6e28a8a900da52f51af.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `diagnostic-integrity-verify-4a79d24ec2a3-signature-40e38bb71743896e79101e871d67075795c35ce9.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `diagnostic-integrity-verify-4a79d24ec2a3-signature-0053d8bd51dc2ea7a1b7a0c4d51ded4343eb12b2.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `diagnostic-integrity-verify-4a79d24ec2a3-signature-6650eba3de3862e9cb9d915faa819c46dca362fb.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `diagnostic-integrity-verify-4a79d24ec2a3-dco.log` | `9125c56e9a29ee4d10f55333936c8e50a0bd20a83dc4a44df0db3f51f7d6c151` |
| `diagnostic-integrity-verify-4a79d24ec2a3-repository.log` | `bc63a12a7e844cd5c8103fc09378b00cfcaa3704cbdfaa9361e2b228f6701f6e` |
| `diagnostic-integrity-verify-4a79d24ec2a3-focused.log` | `eea170734d95ad7c94b270d9984988fa2e0e133ee1e9e3895cc8303360dbc078` |
| `diagnostic-integrity-verify-4a79d24ec2a3-openbsd-test-build.log` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `diagnostic-integrity-race-4a79d24ec2a3-race.log` | `c6d3027bdd76dbb90f03b4db19c406235825a9d2089c7df0af067a7e2496c25c` |
| `diagnostic-integrity-working-1.jsonl` | `213b25dfffa7c7a30b1a01a1a5b027ee7e601b2b4439dbb204c41befccd1aec0` |
| `diagnostic-integrity-working-2.jsonl` | `9b530e8aca14b31c1173333e45959da966b8c2c081da0297cf8a624cced3c7ec` |
| `diagnostic-integrity-working-3.jsonl` | `edec5c7b404773fbe9430ce6eaa331440b525f8aa3af5ffb40c99292aa1fad03` |

| Changed executed input | SHA-256 |
| --- | --- |
| `tools/unbound-build/bootstrap_caller.go` | `5d32badb2d84e5ea8e4a4a9ca18aeacf594cb1a11f805293d1bfb7a6b7854b77` |
| `tools/unbound-build/bootstrap_caller_test.go` | `0cad94b959943c0f6b957c90a60c258dd3807fd432b8e797da02f2a095da9f62` |
| `tools/unbound-build/bootstrap_inventory_test.go` | `3380fdb0d656ef729b9c589055b4f4a9275b8904d0da7eb691db127f82ae806c` |
