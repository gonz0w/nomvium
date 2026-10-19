# Fixed supervisor completion owner

Scoped research outcome [#167](https://github.com/gonz0w/nomvium/issues/167), under
#55 and broader #22. LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08, M1-01 and
M1-09 follow the reviewed [constructor/supervisor packet](../milestones/M1/NATIVE-STOP-CONSTRUCTOR-TDD.md),
[bootstrap design](../milestones/M1/NATIVE-COMPILER-BOOTSTRAP-TDD.md) and
[inner command receipt](command-ownership-records.md).

One batch supplies an internal Go completion runner, held route/output guards,
complete-output checks, separate outer cleanup records and behavioral/host tests.
The native caller remains unwired; no management handler or operator command
launches jobs, and no C helper/compiler or artifact is admitted.

## Completion and two ownership levels

Only ordinary ten-second and compile forty-second profiles exist, measured from
runner entry through completion checks. Context and monotonic deadlines bracket
ordinary operations. The existing ten-second stopped-child and thirty-second
bootstrap owners retain their bounds. A private factoring of stop/identity
observation reuses the reviewed ownership and strict cleanup without queue
allocation/registration, event observation or resume. No completion resume method
exists. Fixed twenty-millisecond completion pauses stay under the existing
3,000-poll/history ceilings; they do not change bootstrap polling or C inner limits.

StartProcess creates one direct child/private session using held FD0/1/2 and fixed
PATH/LC_ALL. A runner rejects concurrent/reentrant calls. Internal argv, expected
digest and callback table are copied before callbacks. There is no operator
executable, PID, signal or duration surface. The future native caller must seal
and authenticate the exact supervisor vector; this primitive defines no native
command registry or new wire grammar.

Wait only for the child's actual narrow SIGSTOP and independently require its
group/session to equal its PID and exclude the owner. Completion differs from
bootstrap pre-exec stop: C must stop after complete output and inner cleanup.
A stop/record cannot authenticate native chronology. Metadata/ABI jobs have no
command child and cannot borrow its ownership receipt.

Copy bounded output after stop; require nonempty stdout and empty stderr. The
required trusted checker gets private copies and the actual outer PID. It must
check complete metadata/ABI/inner-command data against independent facts. Keep
original bytes and outer ownership separately. Checker success is not a native
or compiler admission token. Outer SIGKILL cannot replace inner waitid full signed
zero. A completion receipt fails bootstrap qualification because registration,
resume and non-reaping event are absent.

## Held routes and failure boundaries

Hold canonical absolute private 0700 root and executable references with an
independently expected SHA-256; digest equality supplies no release/patch/source/
include/tool/kernel/ABI/profile authentication. Executable reads use the existing
64 MiB ceiling. Three distinct fresh single-link regular 0600 input/output/error
routes are fixed under that root. Empty input is read-only; outputs are read-write,
each <=64 KiB. Verify actual owner/inode/path/mode/link/access/inheritance/digest
around ordinary operations. Close only extra root/executable references; caller
FD0/1/2 remain open. Held `ReadAt` hashes preserve offsets. Immutable executable/stdin and fixed-root
metadata includes original group/change time, with a final whole-set pass after
later hashes. Mutable outputs keep private inode/owner/group/mode/link/access/cap
checks while legitimate content/size changes remain allowed. Original guards span
constructor canonicalization, owned opens, metadata and each hash read; late opens
are closed on failure and caller-owned descriptors remain open.

The ordinary/compile deadline now covers initial route/hash work. C-owner handoff
begins its enclosing deadline before reservation/provenance/controls; the outer
runner retains that earlier cap rather than renewing it at launch. Original guard
and context failures remain joined. Full C-route validation remains at ordinary
boundaries, while a separately sealed internal read-proof callback repeats only
the independent authority checks per chunk. Re-entering full route hashing per
chunk would multiply content reads and exhaust the unchanged deadline. The ordinary
entry rejects this sealed-only field; no operator callback surface is introduced.
Separate sole-wait/group cleanup reservation and its existing clocks still apply
after ordinary cancellation/expiry.

The [shared held publication reader](bootstrap-publication-read.md) now guards each
actual bounded read and its original before/after metadata, preserving returned
failed prefixes and simultaneous original I/O/context errors. It requires private
held owner/group/mode/link/access/flags and full read-interval metadata stability.

Copy output before the checker and compare held bytes afterward. Closed/replaced
routes, root drift, cap overflow and same-size overwrite fail without replacing
the first copied bytes. A checker may mutate its own slices safely. The namespace
must exclude untrusted concurrent/root writers and external waiters; guards are
observations, not continuous protection.

Every born owner is cleaned after launch/stop/read/check failure. Separate positive
sole-wait/private-group reservation is mandatory even after ordinary route/context
failure; missing/denied reservation forbids later target mutation and requires VM
teardown. Strict cleanup kills the group before sole terminal Wait4, independently
proves PID/group absence and uses five-second reap/two-second absence bounds.
Failed signals remain failed, with no zombie EPERM exception. Successful outer
completion retains actual raw SIGKILL. Early terminal reap preserves zero/nonzero
raw status, skips all later mutation and only probes absence. Go never adopts an
inner PID; uncertain inner ownership/escaped descendants require VM teardown.

Bounded completion plus cleanup is <=17/47 seconds. Synchronous file/syscall/
callback operations are not preemptible and require independent VM/guest/phase
inventories for native use. No budget extension, compile retry or phase borrowing
is introduced.

## Failed publication originals

A born owner that fails before the normal stopped-output read now retains a
bounded failure snapshot after outer cleanup. Each still-unread stdout/stderr
stream is attempted once, using only its originally held inode with private
0600 owner/single-link/read-write/CLOEXEC checks before and after the read.
The before/after failure snapshot also compares full observed metadata, including
change time/group, without requiring the original empty size or an expired
ordinary context. It preserves a bounded original prefix on observed drift.
Namespace replacement is never followed. Unsafe/closed output remains refused
while the independent safe stderr can still be retained. Existing read prefixes
and errors are never retried or replaced, even if cleanup changes file contents.
Read-at offsets stay unchanged; each failed stream may retain one overflow byte.
Attempted-empty and unattempted reads are separate scalar facts.

This restricted export does not require a now-failed ordinary namespace/context
guard and does not provide interpretation, signal/wait authority, successful
cleanup or native admission. The original owner failure remains failed; only the
normal stopped path may invoke its checker. Independent VM teardown still bounds
blocked filesystem operations and uncertain ownership. The C handoff reserves
all four stream overflow sentinels, the history sentinel and both v2 capsule
sentinels before provenance/birth, inside the unchanged aggregate limit.

The [proposed complete transport amendment](../milestones/M1/NATIVE-COMPLETION-TRANSPORT-TDD.md)
reviews C encoding, sealed Go decoding/comparison, raw failure evidence, accounting
and native tests together. It remains unadopted; this failure-retention change
implements no wire protocol or native producer.

## Evidence and remaining gates

Disposable Darwin outer fixtures exercise both profiles, no resume, kill-before-
reap/absence, copied vectors/callbacks/bytes, late launch/check failures, early
zero/nonzero exits, cancellation, stderr/caps/route mutation and reentrant rejection.
Incomplete caller inputs fail before birth. Denied reservation uses a synthetic
owner to avoid a deliberate host leak. A synthetic existing NV_STOP_OWNER full
status-256/raw-zero record rejects inner success despite complete outer cleanup.
No C inner child or installed native ABI runs.

Clean signatures/author DCO, make verify, completion/bootstrap regressions, relevant
race and OpenBSD test cross-build are required. No parser/wire changes or new fuzz
result. Fixed deadline wiring and short cancellation tests are not measured native
forty-second timing. All original failed/skipped EOF/SERVFAIL/host limitations stay.

Native C launcher/poll history/guards/helper chronology, installed source/patch/
include/tool/kernel/ABI/FD/thread/process/descendant/profile authentication,
bootstrap quarantine/replay/artifact admission, constructor/collector/export/eight
arms and broad #55/#22 stability/personal-use gates remain unfinished. No dependency,
Actions, base/resolver patch, installed service, deployment or live-system change.


## Clean candidate receipt

Executed signed candidate `2ecab39c0d5974c9f0a74f727d566e643847877c`, tree `b5dfd2217a2e4e05be4936b7446f4aa31bcd1fcb`,
main base `8f5bdfe4229e7d2ff1800571836c749a06fb9b83`; title `feat(lab): own fixed supervisor completion profiles`.
Fresh checks ran from `2026-10-13T23:39:02.057814+00:00` through `2026-10-13T23:39:48.297821+00:00` UTC on
`Darwin 27.0.0 arm64`, `go version go1.27.1 darwin/arm64`. Relevant race binds to the same candidate
and all nineteen implementation/test hashes below. The later receipt-only descendant
receives fresh final make verify/signature/DCO checks with these bytes unchanged.

Clean make verify passed foundation/license/links/pins, ShellCheck/Gitleaks,
305 Python tests, Go fmt/vet/tests and configured OpenBSD builds. Full-range
contributor SSH signatures and matching author DCO passed separately. All 257
focused completion/bootstrap test entries passed without fail/skip; related
completion/bootstrap/stopped-child race passed. CGO-disabled OpenBSD/amd64 test
cross-build passed, SHA-256 `c7f8b1c3c79966241e80b6ffa6f1f7be5e7f657a4db406da44edda36a9d89bc9`; the binary was not executed.

Working runs 1/2 failed nine leaf cases, their suites and package: the test-binary
vector lacked the Go argument separator, producing early status 2 instead of
running the fixture. Those original logs remain unchanged. The corrected vector
in run3 passed256 entries; run4 passed257 after adding caller snapshot and actual
late-launch cleanup regressions. A Darwin-only unused test-helper reference was
removed before native cross-build; no foreign target headers or defines were used.
A documentation patch context mismatch was corrected before any file write.
These preparation failures are not native/compiler/ABI results or substituted
for the fresh clean candidate checks above.

Canonical PR166 at `8f5bdfe4229e7d2ff1800571836c749a06fb9b83` exactly matches the
reviewed preceding tree and passed independent GitHub/known-key local GPG signature
and author DCO verification; the key trust warning remains preserved. #165 is Done
only for its scoped diagnostics. C/native helper/owner/input/ABI/profile/chronology,
bootstrap/compiler/artifact, VM/guest/phase and broader #55/#22 acceptance remain
unfinished. All earlier failed/skipped EOF/SERVFAIL and host limitations are retained.

| Candidate check log | SHA-256 |
| --- | --- |
| `completion-verify-2ecab39c0d59-signature-2ecab39c0d5974c9f0a74f727d566e643847877c.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `completion-verify-2ecab39c0d59-dco.log` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `completion-verify-2ecab39c0d59-repository.log` | `e735b17486fd415ece659bee61c38468a019e8df5a936658dbe222d5ca954cfc` |
| `completion-verify-2ecab39c0d59-focused.log` | `8645ac63d22a0b15c306af669e1cb2e8892de26c5f8712075b50820b148f09d8` |
| `completion-verify-2ecab39c0d59-openbsd-test-build.log` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `completion-race-2ecab39c0d59-race.log` | `60550527bec400f104121f029977637f99c4f7f8f4214692023519bdb3106540` |
| `completion-working-1.jsonl` | `27d8089200191b78e3caca22d4320b0a288f141131f0ced77635e20099223ef8` |
| `completion-working-2.jsonl` | `33477afe433540cefbd9d7c33912c9df9cf3e106e82fa6adafb10fe455f09fcf` |
| `completion-working-3.jsonl` | `c822d06fcb10f9cd80253bf800f47e8682c4c0d6843c824e0a32e624d480a9b8` |
| `completion-working-4.jsonl` | `5b0d9ad8f2beb3fe153f7ec960be790ece5ba0e143e69c2d482e992f53b9b771` |
| `completion-canonical-merge-verify.log` | `decb17d03c9892337cd6ebbab1b77f7018e7ac9e521dc54ca54e537683fa7920` |

| Executed implementation/test input | SHA-256 |
| --- | --- |
| `tools/unbound-build/bootstrap_caller.go` | `5d32badb2d84e5ea8e4a4a9ca18aeacf594cb1a11f805293d1bfb7a6b7854b77` |
| `tools/unbound-build/bootstrap_caller_darwin_test.go` | `b8a7137293aee3651e064428701b42a8f40a3e20510ad435ff7d6deb9e76e16b` |
| `tools/unbound-build/bootstrap_caller_test.go` | `0cad94b959943c0f6b957c90a60c258dd3807fd432b8e797da02f2a095da9f62` |
| `tools/unbound-build/bootstrap_child_openbsd.go` | `73fd6b614ee2dbf15440fd173568109bb9b642d5d0e3a4b7807a2cc4dc1f2d78` |
| `tools/unbound-build/bootstrap_child_other.go` | `63c88f219b0bc3ba921e7a2f10f20c0b1bd43102bee5360b12d37558a89ca1a6` |
| `tools/unbound-build/bootstrap_event.go` | `ac9dfc1630587b449f7975d3eb9ded6efef15ca6d8d6c8b77b194fd491aba7cd` |
| `tools/unbound-build/bootstrap_event_test.go` | `0ee6c058fe4832da3303e50cdea666cf6571df07f740b8ec7c2e1c411f2dd5a2` |
| `tools/unbound-build/bootstrap_host_darwin_test.go` | `f077db70b6cafa5eec5f86f1372848c0086f9043ca484b0ea673e452386bbffc` |
| `tools/unbound-build/bootstrap_inventory.go` | `99f54980efd02e3692ade96b3443e47d6cb564c8c18ab30f3db1a7a4f9a196a3` |
| `tools/unbound-build/bootstrap_inventory_test.go` | `3380fdb0d656ef729b9c589055b4f4a9275b8904d0da7eb691db127f82ae806c` |
| `tools/unbound-build/bootstrap_queue_bsd.go` | `5f8dfb3925a0f2e504bc09adc09119a839f17c1f642e28951326030bddfbd345` |
| `tools/unbound-build/bootstrap_queue_bsd_test.go` | `b60d3253016391bce0809326f751467b74f66505f4b8f2bc6d7dde00e18cbe1b` |
| `tools/unbound-build/bootstrap_queue_openbsd.go` | `49decbd121839b3b4a38a0d722ae495f33a55d745b8d0de69a137af351540403` |
| `tools/unbound-build/bootstrap_queue_other.go` | `13fbdf4d104d5185386ba2c08fab3b1b0ba710cdb8c1e987d735c59f24f2562c` |
| `tools/unbound-build/command_owner_records.go` | `7f73c14352f5d27fc625dd148b4a61e3cb83b6591c0f0b7ffe1d4663d74cbacb` |
| `tools/unbound-build/main.go` | `88925ddc69014d2a51d8b09250f8ab315d085cb11c8a6fb137550be3236e2f4a` |
| `tools/unbound-build/stopped_child.go` | `47d676e294ef8bde7392e415d84c8b048cf295e4c2a4374c0d6acced8cd044ed` |
| `tools/unbound-build/supervisor_completion.go` | `f9d41b917f10b680b4a9b92c9402cc0f31f3abe8fcaededfdd22e2158bba166c` |
| `tools/unbound-build/supervisor_completion_test.go` | `757d51e8c9dde4b22520f477a529157d6b496b5705669d45cc636dfb3a58d954` |
