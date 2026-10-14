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
minimum controlled counts: seven Go self-children, three C fixtures at two owner
levels, one provisional compile owner or two full-status compile owner levels.
Actual larger native qualification inventories must still fit 32 primary/64 processes.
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
