# Compiler bootstrap artifact admission coordinator

Scoped research outcome [#173](https://github.com/gonz 0 w/nomvium/issues/173), under
#55/#22. LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08 and M 1-01/M 1-09 follow
the reviewed [bootstrap Test Design](../milestones/M 1/NATIVE-COMPILER-BOOTSTRAP-TDD.md),
[constructor packet](../milestones/M 1/NATIVE-STOP-CONSTRUCTOR-TDD.md) and
[C supervisor contract](../milestones/M 1/C-SUPERVISOR-TDD.md). PR 172's merge and
continuation authorize this isolated research component. Policy, inventory,
artifact checks, behavioral tests and evidence form one review batch.

## Policy and authority

The internal [coordinator](../../tools/unbound-build/bootstrap_admission.go)
implements the complete ordered admission policy. Its
[tests](../../tools/unbound-build/bootstrap_admission_test.go) use real disposable
held files and synthetic authentication, process observations, statuses and clocks.
They launch no native compiler or capability child. There is no runtime caller,
CLI, operator vector/PID/signal API, new dependency, Action, base patch or service.

`PolicyAccepted` means the supplied trusted stage results satisfy this policy.
It is not an installed authentication result, native qualification token or
constructor authority. Authentication and qualification are not established by a
nonzero digest, receipt shape, successful callback or passing host test.

A future trusted native producer must authenticate the exact restricted guest,
installed release key, signed patch/reboot receipts, userland/kernel source and
include closure, compiler/linker/loader/libc/Go and transferred candidate source/
executable. It must independently qualify ABI, queue behavior, real/effective
credentials, descriptors/threads/profiles, namespaces, output closure, compiler
containment and VM ownership. Those inputs and runtime adapters remain unavailable;
the coordinator cannot yet run the native sequence. Existing exec.Cmd-based lab
receipts and the merged unwired C source cannot supply this missing authority.

The fixed internal callbacks separate revalidation (`Check`), owned stage execution
(`Run`), independent validation of complete originals (`Validate`), and a trusted
held artifact reference (`Hold`). The actual process owners enforce their existing
execution/poll/cleanup limits. Every callback is bounded and cooperative under
those trusted contracts. The coordinator does not spawn a timeout goroutine, kill,
wait, adopt a reported PID, tear down a VM, or pretend it can preempt blocked I/O.
An independent VM owner must contain an escaped or uncertain descendant.

## Ordered stages

| Stage | Required policy result |
| --- | --- |
| Authenticate | Complete independently bound input/namespace/VM evidence; no compiler. |
| Qualify Go | Complete fixed self-child qualification, including retained expected failure/alias evidence and ownership checks, validated independently. |
| Build supervisor | Qualified Go owner, fixed source/vector, encoded-zero raw status and complete cleanup. Artifact remains quarantined; full compiler status is absent. |
| Build fixture | Second provisional build under the same ownership restrictions; independently bound fixture source/vector. |
| Qualify C | Trusted qualification of the quarantined supervisor/fixture, full signed waitid and native ABI/queue/guards/containment at both owner levels. No constructor or probe. |
| Replay supervisor | Identical supervisor source/vector, genuine full signed zero, raw agreement, complete inner/outer cleanup and exactly identical held artifact bytes. |
| Build probe | Fourth compiler attempt, admitted replay prerequisite and full signed-status/ownership evidence; no capability constructor execution. |

Qualification originals may include deliberately failed cases. Only the trusted
independent validator can determine whether the specified complete qualification
was established; a stage success string cannot erase those originals. Compiler
quarantine never acquires invented siginfo/full status. Replay is a separate full
status result; it cannot repair or rewrite either provisional compiler receipt.

Full compiler results retain the independently bound inner PID and original
command record, require matching outer output, parse the existing bounded record
and use the existing full-status validator. Signed 256/raw-zero and negative
aliases, unknown status, wrong PID/UID/code/raw status and incomplete inner cleanup
fail. The outer compile completion must report its actual positive private group/
session, expected completion stop, group kill, terminal SIGKILL, reap and absence,
without resume/registration/terminal-event borrowing. That expected outer death
never substitutes for the inner compiler's successful exit.

## Namespace and artifact checks

The subsequent #177 batch connects mandatory
[held ELF metadata admission](native-bootstrap-runtime.md#held-elf-metadata-admission).
Expected profiles are bound before any stage; each held compiler image must match
its prior target/loader/direct-library metadata before receiving an accepted digest.
Metadata reads consume the original preparation/context/guest/VM windows, and file
identity/size/mtime plus before/after full-image hashes must remain stable. This
policy does not supply authenticated installed profiles or native qualification.

The connected #177 follow-up adds mandatory
[compiler dependency admission](native-bootstrap-runtime.md#compiler-dependency-admission)
to this policy. A pre-bound authenticated-input identity and exact fixed compiler
vectors are required before stages run. Each compiler's bounded original dependency
rule is checked against that closure before `Hold`, and replay requires exact
dependency-byte equality. Dependencies consume the existing export budget and
compiler-stage reservation. These checks do not supply the still-missing native
input/held-file/ELF/owner producers. The original candidate receipt below describes
the earlier policy and remains historical evidence for that candidate.

All four independently fixed output routes begin absent in one canonical private
0700 namespace. The coordinator holds/checks the namespace inode, owner, mode,
read-only access and CLOEXEC. A native adapter must own every fixed compiler output
route and any exclusive quarantine relocation that preserves identical replay argv.
It must not require the base linker to preserve a pre-created output inode.

After owned compilation, output closure and receipt validation, `Hold` supplies a
caller-owned read-only artifact descriptor. The coordinator captures its inode,
checks the independently fixed path, canonical route, exact 0700 mode, current
owner, single link, CLOEXEC, nonempty regular contents and 64 MiB cap. It never
opens an artifact path from child output. Caller-owned artifact descriptors remain
held; the coordinator closes only its own additional namespace reference.

Previously held artifacts must retain their inode/route/mode/access/size and digest
at every boundary. Unbuilt routes must remain absent. Source/vector/input/ABI
bindings are immutable copied values and revalidated by the trusted producer.
Swaps, links, early probe output, changed bytes, dirty namespace or lost descriptors
stop the sequence. Independently qualified output closure is still required;
filesystem sampling is not protection against a continuously malicious root actor.

Replay compares size and every byte from held SectionReaders in 32 KiB blocks,
including embedded NUL/non-UTF 8 bytes. Hash equality alone, byte normalization,
recompilation loops or later successful results cannot admit a mismatch. Boundary
revalidation and bounded digest reads follow the comparison before the probe can
start. Candidate digests remain diagnostic on a later failure; only the complete
sequence sets `PolicyAccepted`.

## Reservations and failed evidence

One coordinator instance is consumed by its first attempt. A failure cannot reset
the clock or allowances; success cannot be picked up again. A TryLock spans all
callbacks and reads. Concurrent/reentrant calls return busy without changing the
active operation or requesting its VM teardown.

The independently owned VM deadline must retain 1080 seconds for this guest sequence
and remain within the reviewed 1800-second VM bound. The guest allowance is 1080 s;
preparation accumulates within 120 s and four compiler jobs within 188 s. Each compile
has a complete 47-second stage/cleanup allowance. Actual owners still enforce 30 s/
3000 poll execution, five-second reap and two-second absence. Remaining qualification
preparation must reserve a complete 47-second owner allowance. Revalidation, artifact
reads, qualification and between-job time count as preparation; no new windows or
borrowing from another phase are created.

Before each stage the coordinator preserves outstanding complete compile allowances
and the later eight-arm 720 s plus final export/teardown 52 s. Typed requests expose
remaining primary/process/byte/time allowances; trusted producers must reserve their
complete native inventory before any birth. The coordinator additionally checks
minimum logical jobs separately from controlled processes: seven Go self-children
are 7/7, three C fixture jobs are 3/6, a provisional compiler is 1/1 and a full C
compiler job is 1/2. The [integration review/correction](native-bootstrap-integration.md)
records the change; the original candidate receipt below remains bound to its old
source and synthetic counters.
The subsequent [connected implementation](native-bootstrap-runtime.md) adopts the
reviewed ten C command qualifications plus one inert ABI/clock job (11/21), raising
the complete floor to 22/34 and requiring the original guest-entry epoch. The prior
14/19 synthetic receipt is historical. Actual larger native qualification inventories
must still fit 32 primary/64 processes.
Complete reported export/output inventories fit 128 MiB and must cover retained byte
streams. Stage evidence fits the existing 8,200,192-byte history cap; command records
fit 4 KiB; each metadata/stderr/output stream fits 64 KiB. Native producers must also
enforce finer per-file, row, poll and job limits before writing or launching.

Cancelled contexts, zero/backward/late clocks, late validators/held reads,
insufficient reserves, callback errors, missing originals, unknown/oversized
inventories, stderr and drift fail at the current stage. Attempted and skipped
stages remain distinct, with actual observed clocks, original status/diagnostics
and the accepted prefix retained. Known failed-stage inventories still count;
unknown reports explicitly mark the aggregate incomplete. Failed oversized streams
retain a bounded prefix with `Truncated`, never a falsely complete original.

No retry or later stage follows failure. Operational failure records
`RequiresVMTeardown` as a diagnostic obligation for the independent owner, without
signalling a reported PID or performing teardown here. No native VM or service is
created by these tests; temporary files and test-owned descriptors are cleaned up.
Native authentication, actual compiler/Go/C qualification, byte-identical native
replay, artifact handoff, constructor/eight-arm/collector and #55/#22 acceptance
remain open.

## Candidate-specific portable receipt

Merged PR 172 base `c7e01b56574c2b0676b21cc9cacfdbcf9b5f6816`, tree
`11ab02672ba148764803ddbb4f8ae9015d5bf6d4`, matches its reviewed final tree.
GitHub reports valid verification; independent GPG verification used the existing
isolated known GitHub key `968479A1AFF927E37D1A566BB5690EEEBB952194` and returned
a good signature with the original unknown-trust warning retained. Canonical
author Cam's DCO trailer matches separately. Only scoped #171 is reconciled Done;
#55/#22 and the unfinished native criteria retain their existing status.

Clean signed implementation `2ae53c8840f6d1f74d504af9c8f70bb7c5dd45e9`, tree `91b302a6b0c10896c705599a143b20697beaa572`,
resolved main base `c7e01b56574c2b0676b21cc9cacfdbcf9b5f6816`, exact review title
`feat(lab): coordinate quarantined compiler artifact admission`. Candidate checks ran
`2026-10-14T03:00:27.127867+00:00`–`2026-10-14T03:01:49.394976+00:00` UTC on `Darwin 27.0.0 arm64`,
using `go version go1.27.1 darwin/arm64`. Contributor SSH signature validation and independent author DCO
checks passed. No native C compile or OpenBSD execution was attempted.

Candidate `make verify` passed repository/license/links/pins, ShellCheck, Gitleaks,
305 Python tests, Go fmt/vet/tests and configured OpenBSD Go builds. The focused
COwner/completion/bootstrap/stopped-child JSON suite passed 499 entries, including
109 admission entries, with no failures or skips; related race checks passed.
`FuzzCommandOwner` exercised the existing original-record parser used for full
compiler admission for 15 seconds/two workers:1,216,046 executions, six new inputs,
no failure (15.184 s including setup/finish). CGO-disabled OpenBSD/amd64 test binary
SHA-256 `6f95ea27d60440cb5a29fab26520d1d5492d72de244bb46bdb6f2de2ae2e8dd4` establishes cross-buildability only.

| Implementation input | SHA-256 |
| --- | --- |
| `tools/unbound-build/bootstrap_admission.go` | `a75f6c0ed0a7f0f3af999e58d5b20cf2968e22824f9246aa926bfccf37dd5391` |
| `tools/unbound-build/bootstrap_admission_test.go` | `a0bb85192522c773300e62aba9067c3137c819e7a283cb76fc05a9c976e8684a` |

| Candidate log | SHA-256 |
| --- | --- |
| `signature-2ae53c8840f6d1f74d504af9c8f70bb7c5dd45e9` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `dco` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `verify` | `08c347cf890d6130f7198826e21e469703986b8f05310a9ccc7a93da2e107ffe` |
| `focused` | `d7fedbef30eea75311d0012460d8fcdcad25281c659c55867fe21f47cd7d3a78` |
| `race` | `e2b9b1a10911360e6107add202e6d88ec411e6f0478fd3702464d283d6f28992` |
| `fuzz` | `b026ea9094c2772f953ef886a9cc4590393a259400cde22216d0493bb1acfd36` |
| `openbsd-test-build` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |

Original working checks remain independent. Initial unused-import/parser-call and
an accidental clock-variable compile diagnostic are preserved in the tool
transcript; no original log file is claimed for them. Working 1 passed an earlier
pre-created-artifact model. Review changed that contract so the native linker can
create normal outputs before a held artifact is captured. Working 2 stalled in a
test rendezvous before stage entry and produced an empty buffered log; only the
identified disposable Go/test processes were terminated. Working 3 retains its
actual five-second timeout stack. Working 4 retains namespace rejection because
Go's temporary directory was not the required 0700. The test now sets the private
mode explicitly and bounds its rendezvous. Corrected working 5–8, working 9 race and
working 10 passed, separately from the clean final candidate checks. These are host
working/test failures; they are not native compiler or DNS observations.

| Original working log | SHA-256 |
| --- | --- |
| `admission-working1.log` | `a6a66815eee467d69d234494eb9e0f51b2308fb788252aebe9f05eb71fddcc29` |
| `admission-working10.log` | `1502b15ae57ad7d03ebd591896b0ed006ba9655c8176a6f4bd18ba2ade1f7b36` |
| `admission-working2.log` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `admission-working3.log` | `ba8dce5dd0489746b1080f3aa9e0b24864f2b6aea0d4e786b13ff4df843572b0` |
| `admission-working4.log` | `70ea310a5f5aa849a22b6761b0aafb07f438233f34f2ff2743d9779fb5110328` |
| `admission-working5.log` | `a3fba336f7a65eca9ee106a4f530981909043291e46ac656d92365e4cdee46c8` |
| `admission-working6.log` | `e86a21f7696e51e6f5a56efa40ff9bb4b0d120c4b33ff2ac70dea667220ae576` |
| `admission-working7.log` | `3f93019c39a1684c670c26118be7f9fbc63e111802595098ea356d81a86294df` |
| `admission-working8.log` | `06dbf91567ef241083ddf480b0b7ed08e9a32d3cd763fed7eb146933b7157f71` |
| `admission-working9-race.log` | `e4714ab4e43918eded5c7f2ff27066f01bd413f2cb43d23d0d9b398691e1c57d` |

A documentation-only descendant may record this receipt and clarify the README
without rebinding the implementation result. It must retain both source/test
hashes above, verify every contributor signature and DCO again, and run clean
`make verify` on its exact final head/base/title before publication. No native
input/owner/ABI/descriptor/containment/profile/deadline/replay qualification,
constructor, native DNS/security/recovery/load/soak or personal-use result is
supplied. Historical failed/skipped native evidence is unchanged.
