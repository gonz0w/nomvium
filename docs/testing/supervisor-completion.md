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
FD0/1/2 remain open. Section reads preserve held offsets.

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
