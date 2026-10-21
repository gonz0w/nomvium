# Publisher settlement and terminal waiting

Source-only continuation of [P-SOURCE/1](publisher-source-contract.md).
Installed P/M entrypoints remain refusing. No privileged process, signal,
native DNS, credential/security operation or deployment is authorized here.

## Retained primary-source settlement findings

Review the retained NSD4.15.2 release archive, SHA-256
`bb4d57753c2cc2a641c92dab1021016d25fb4b972920bf4f0bbb8c40c1a9cce2`,
against the exact upstream commit already identified by
[the earlier pinned review](../../research/nsd-tcp-drain.md). This is local
primary-source review, not a fresh retrieval or installed-binary equivalence.
The fresh fetch was rejected before execution under the no-upstream-contact
restriction; it is not retried or replaced with another network route.

- [remote.c:900-912](https://github.com/NLnetLabs/nsd/blob/6b0d95b44f987ab6ed408006629080f743c7f60e/remote.c#L900-L912)
  queues the zone-file check, schedules reload and sends `ok` immediately.
- [remote.c:1127-1149](https://github.com/NLnetLabs/nsd/blob/6b0d95b44f987ab6ed408006629080f743c7f60e/remote.c#L1127-L1149)
  returns `state: primary` without a serial for an ordinary primary zone.
- [remote.c:2261-2266](https://github.com/NLnetLabs/nsd/blob/6b0d95b44f987ab6ed408006629080f743c7f60e/remote.c#L2261-L2266)
  exposes only xfrd's current `reload_pid` through `serverpid`.
- [ipc.c:552-591](https://github.com/NLnetLabs/nsd/blob/6b0d95b44f987ab6ed408006629080f743c7f60e/ipc.c#L552-L591)
  handles internal DONE/FAILED notifications, consumes task results and can
  schedule further reload work. The external PID snapshot has no caller token,
  target digest, failure bit or queue-empty assertion.
- [server.c:2474-2523](https://github.com/NLnetLabs/nsd/blob/6b0d95b44f987ab6ed408006629080f743c7f60e/server.c#L2474-L2523)
  retries the quit-sync request on timeout. EOF or a nonretryable read error
  also advances the callback; an observed server PID cannot certify every old
  worker's reaping.
- [remote.c:3320-3348](https://github.com/NLnetLabs/nsd/blob/6b0d95b44f987ab6ed408006629080f743c7f60e/remote.c#L3320-L3348)
  combines old/new worker statistics. Statistics are not a per-request barrier.

Consequently this reviewed stock control surface supplies no supported positive
predicate for the existing exact-request queue/retirement contract. A quiet
timer, changed PID, command success, or repeated point DNS answers must not
populate `publisherReloadSettlement`. No positive provider is implemented by
relabeling those observations. Earlier EOF/SERVFAIL findings remain failures.

## Proposed backend decision, not adopted

Recommend an appliance-local NSD completion extension on the existing protected
control path, rather than pretending the stock commands provide a barrier.
Its bounded request must be tied to the one enrolled zone, consumed publisher
attempt, target SOA and exact file identity/digest under the existing exclusive
installation window. A positive reply must identify that task's actual success,
exclude competing/queued effect sources, and prove the required old-generation
retirement/reaping before publishing a completion receipt. Failure, restart,
lost reply or uncertain retirement remains Busy/Recovery. The exact queue-token
and worker-reaping implementation still needs a bounded patch contract and
independent review; this document does not claim it already exists.

Adopting this direction for source implementation would approve an appliance
NSD patch/build and its maintenance/provenance burden, within the current
single-zone authority. It would not authorize activation, native experiments,
upstream contact, a new listener or any live effect. Native source/binary and
continuity/resource qualification remain mandatory.

The practical alternative is stock NSD with an explicitly stopped, fully reaped
old instance and cold start from the committed zone. That introduces planned DNS
outages and service-lifetime authority beyond this one-shot helper. It is not a
drop-in solution under the unchanged continuity requirements. Keeping stock NSD
without either mechanism leaves positive publication blocked.

## Bounded terminal waiting source contract

The authenticated Go1.27.3 SDK's `src/os/wait_unimp.go` includes OpenBSD/Darwin
and explicitly documents the concurrent Process.Wait/Signal PID-reuse race.
Do not implement cancellation with a background blocking Wait plus Kill.

Reuse the private exact-child/resource lease boundary. Use `os.StartProcess`
with the existing fixed executable, environment, credentials and actual file
descriptors. Serialize nonblocking `Wait4(exactPID, WNOHANG)` and the one stop
attempt with one private child mutex. No other code may reap that child. Only an
exact terminal wait status consumes it; no PID/group discovery or broad signal.
After that status, release Go's handle bookkeeping once, never call Wait again.
Unknown status, ECHILD, mismatched PID or release failure retains uncertainty and
the enclosing lease; no retry, new signal or replacement follows.

Bound terminal observation to two seconds, then allow the existing one exact
child KILL escalation and two seconds for nonblocking reaping, polling no faster
than every ten milliseconds between live observations, apart from the first
post-stop cleanup check. Clamp initial observation to an earlier existing
transaction deadline. These are provisional source bounds, not accepted native
latencies or proof that a syscall/whole invocation finishes within that time.
Any deadline crossing refuses normal completion and NoApply, even if cleanup is
subsequently proved. A kill request is never reclamation proof. No goroutine
may outlive the controller; final timeout keeps ownership and blocks replacement.
Channel close and the independent lease's descendant/FD/resource proof remain
required after actual reap. The controller does not manufacture that proof.

The five [independently supplied expectations](../../../internal/adminauth/testdata/publisher-wait-independent.json)
and this contract were frozen at `b757376` before the wait-controller Go. A later
expanded content review additionally covers timely/nonzero/late exit, killed or
stuck children, signal errors, lease failure and poll/stop ordering. Its arrival
after initial code is retained honestly. All syscall/signal/release operations
in the new tests are synthetic; no native child is created or signaled.
